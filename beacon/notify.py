"""Telegram + Discord notifications.

A notification is a plain dict (the same shape for CVE and health alerts):

    {kind, title, severity, summary, fields: [[name, value]...],
     items: [{id, url, severity, score, text, kev, unverified}...], more, link}

It is stored in the ``notifications`` table first, then delivered to every
configured channel; failed deliveries are retried by the daemon.
"""
from __future__ import annotations

import html
import json
import logging
import re
import time
from datetime import datetime, timezone

import requests

from .db import DB, now_iso

log = logging.getLogger("beacon.notify")

ICONS = {"cve": "🚨", "kev": "⚠️", "health_down": "🔴", "health_up": "🟢", "test": "🔔"}
COLORS = {"CRITICAL": 0xE5484D, "HIGH": 0xF76B15, "MEDIUM": 0xF5B800, "LOW": 0x3E9B4F,
          "UNKNOWN": 0x8B8D98, "OK": 0x30A46C, "DOWN": 0xE5484D, "INFO": 0x5B8DEF}
TELEGRAM_LIMIT = 4096
MAX_ATTEMPTS = 5


def _clip(text, limit: int) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _item_label(item: dict) -> str:
    bits = [item.get("severity") or "UNKNOWN"]
    if item.get("score") is not None:
        bits.append(str(item["score"]))
    if item.get("kev"):
        bits.append("KNOWN EXPLOITED")
    if item.get("unverified"):
        bits.append("version unverified")
    return " · ".join(bits)


def _http_url(url) -> str:
    return url if isinstance(url, str) and url.startswith(("http://", "https://")) else ""


# ----------------------------------------------------------------- Telegram

def telegram_text(note: dict) -> str:
    """Render as Telegram HTML (only <b>, <a>; everything else escaped)."""
    e = html.escape
    head = [f"{ICONS.get(note.get('kind'), '🔔')} <b>{e(_clip(note.get('title'), 200))}</b>"]
    if note.get("summary"):
        head.append(e(_clip(note["summary"], 600)))
    for name, value in note.get("fields") or []:
        head.append(f"<b>{e(_clip(name, 60))}:</b> {e(_clip(value, 300))}")
    tail = []
    link = _http_url(note.get("link"))
    if link:
        tail.append(f'<a href="{e(link, quote=True)}">Open Beacon dashboard</a>')
    lines, hidden = [], int(note.get("more") or 0)
    budget = TELEGRAM_LIMIT - 200 - sum(len(x) + 1 for x in head + tail)
    items = note.get("items") or []
    for idx, item in enumerate(items):
        url = _http_url(item.get("url"))
        ident = e(_clip(item.get("id"), 60))
        ident = f'<a href="{e(url, quote=True)}">{ident}</a>' if url else f"<b>{ident}</b>"
        line = f"• {ident} — {e(_item_label(item))}"
        if item.get("text"):
            line += f"\n  {e(_clip(item['text'], 220))}"
        if len(line) + 1 > budget:
            hidden += len(items) - idx
            break
        budget -= len(line) + 1
        lines.append(line)
    if hidden:
        lines.append(f"…and {hidden} more")
    return "\n".join(head + ([""] + lines if lines else []) + ([""] + tail if tail else []))


def telegram_payload(note: dict, chat_id: str, thread_id: str = "") -> dict:
    payload = {"chat_id": chat_id, "text": telegram_text(note), "parse_mode": "HTML",
               "link_preview_options": {"is_disabled": True}}
    if thread_id:
        payload["message_thread_id"] = int(thread_id)
    return payload


# ------------------------------------------------------------------ Discord

def _md(text) -> str:
    """Escape Discord markdown in untrusted text."""
    return re.sub(r"([\\*_~`|>\[\]()#])", r"\\\1", str(text or ""))


def discord_payload(note: dict) -> dict:
    kind = note.get("kind")
    color_key = {"health_down": "DOWN", "health_up": "OK", "test": "INFO"}.get(kind, note.get("severity") or "UNKNOWN")
    desc = [_md(_clip(note.get("summary"), 600))] if note.get("summary") else []
    hidden = int(note.get("more") or 0)
    items = note.get("items") or []
    budget = 3000 - sum(len(d) for d in desc)
    for idx, item in enumerate(items):
        url = _http_url(item.get("url"))
        ident = _md(_clip(item.get("id"), 60))
        ident = f"[{ident}]({url.replace(')', '%29').replace(' ', '%20')})" if url else f"**{ident}**"
        line = f"• {ident} — **{_md(_item_label(item))}**"
        if item.get("text"):
            line += f"\n  {_md(_clip(item['text'], 220))}"
        if len(line) + 1 > budget:
            hidden += len(items) - idx
            break
        budget -= len(line) + 1
        desc.append(line)
    if hidden:
        desc.append(f"…and {hidden} more")
    embed = {
        "title": _clip(f"{ICONS.get(kind, '🔔')} {note.get('title', '')}", 256),
        "description": _clip("\n".join(desc), 4096),
        "color": COLORS.get(color_key, COLORS["UNKNOWN"]),
        "fields": [{"name": _clip(n, 256) or "-", "value": _clip(_md(v), 1024) or "-", "inline": len(str(v)) < 40}
                   for n, v in (note.get("fields") or [])[:25]],
        "footer": {"text": "Beacon watchtower"},
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    link = _http_url(note.get("link"))
    if link:
        embed["url"] = link
    # allowed_mentions: never let scraped advisory text ping @everyone / roles
    return {"username": "Beacon", "allowed_mentions": {"parse": []}, "embeds": [embed]}


# ----------------------------------------------------------------- delivery

class Notifier:
    def __init__(self, cfg, db: DB, session=None, sleep=time.sleep):
        self.cfg = cfg
        self.db = db
        self.session = session or requests.Session()
        self.sleep = sleep
        self._last_send = 0.0

    def channels(self) -> dict:
        return {"telegram": bool(self.cfg.telegram_token and self.cfg.telegram_chat_id),
                "discord": bool(self.cfg.discord_webhook_url)}

    def _redact(self, text: str) -> str:
        for secret in self.cfg.secrets():
            text = text.replace(secret, "***")
        return text[:300]

    def _post(self, url: str, payload: dict, params=None) -> tuple[bool, str]:
        """POST JSON; honour 429 retry_after (Telegram + Discord) twice."""
        for attempt in range(3):
            pause = self._last_send + self.cfg.notify_pause - time.monotonic()
            if pause > 0:
                self.sleep(pause)
            try:
                resp = self.session.post(url, json=payload, params=params, timeout=15,
                                         headers={"User-Agent": "Beacon (https://localhost, 1.0)"})
            except requests.RequestException as exc:
                return False, self._redact(f"{type(exc).__name__}: {exc}")
            finally:
                self._last_send = time.monotonic()
            try:
                body = resp.json() if resp.content else {}
            except ValueError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            if resp.status_code == 429 and attempt < 2:
                retry = (body.get("parameters") or {}).get("retry_after") or body.get("retry_after") \
                    or resp.headers.get("Retry-After") or 1
                try:
                    retry = float(retry)
                except (TypeError, ValueError):
                    retry = 1.0
                self.sleep(min(retry, 30.0))
                continue
            if 200 <= resp.status_code < 300 and body.get("ok", True) is not False:
                return True, ""
            detail = body.get("description") or body.get("message") or resp.text[:200]
            return False, self._redact(f"HTTP {resp.status_code}: {detail}")
        return False, "rate limited"

    def send_telegram(self, note: dict) -> tuple[bool, str]:
        url = f"{self.cfg.telegram_api_base}/bot{self.cfg.telegram_token}/sendMessage"
        return self._post(url, telegram_payload(note, self.cfg.telegram_chat_id, self.cfg.telegram_thread_id))

    def send_discord(self, note: dict) -> tuple[bool, str]:
        return self._post(self.cfg.discord_webhook_url, discord_payload(note), params={"wait": "true"})

    def notify(self, note: dict) -> int:
        """Record the notification and try to deliver it. Returns its id."""
        nid = self.db.x("INSERT INTO notifications(kind, title, payload, created_at) VALUES(?,?,?,?)",
                        (note.get("kind", "info"), note.get("title", ""), json.dumps(note), now_iso()))
        self._deliver(self.db.one("SELECT * FROM notifications WHERE id=?", (nid,)))
        return nid

    def _deliver(self, row: dict) -> None:
        note = json.loads(row["payload"])
        configured = self.channels()
        updates = {"attempts": row["attempts"] + 1}
        for channel, send in (("telegram", self.send_telegram), ("discord", self.send_discord)):
            if row[f"{channel}_status"] == "sent":
                continue
            if not configured[channel]:
                updates[f"{channel}_status"], updates[f"{channel}_error"] = "skipped", "not configured"
                continue
            ok, err = send(note)
            updates[f"{channel}_status"], updates[f"{channel}_error"] = ("sent", "") if ok else ("failed", err)
            if ok:
                log.info("notification %s delivered to %s: %s", row["id"], channel, row["title"])
            else:
                log.warning("notification %s to %s failed: %s", row["id"], channel, err)
        sets = ", ".join(f"{k}=?" for k in updates)
        self.db.x(f"UPDATE notifications SET {sets} WHERE id=?", (*updates.values(), row["id"]))

    def retry_failed(self) -> int:
        """Re-send notifications whose delivery failed or was never attempted."""
        configured = self.channels()
        rows = self.db.q("SELECT * FROM notifications WHERE attempts < ? AND "
                         "(telegram_status IN ('failed','pending') OR discord_status IN ('failed','pending')) "
                         "ORDER BY id LIMIT 20", (MAX_ATTEMPTS,))
        n = 0
        for row in rows:
            if any(configured[c] and row[f"{c}_status"] in ("failed", "pending") for c in configured):
                self._deliver(row)
                n += 1
        return n
