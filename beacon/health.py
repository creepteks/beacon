"""Health monitoring of stack components (GET <component>/api/health)."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

import requests

from .db import DB, now_iso
from .sources import USER_AGENT, parse_date

log = logging.getLogger("beacon.health")

DEFAULT_PATH = "/api/health"
BAD_STATES = {"down", "fail", "failed", "failing", "error", "unhealthy", "critical", "red", "ko", "false"}


def normalize_health_url(value: str) -> str:
    """A bare base URL gets the conventional /api/health path appended."""
    value = (value or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "http://" + value
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("health URL must be http(s)://host[:port][/path]")
    path = parts.path if parts.path not in ("", "/") else DEFAULT_PATH
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def probe(url: str, timeout: float = 5, verify: bool = True, session=None) -> tuple[bool, str, int | None]:
    """Return (healthy, detail, latency_ms)."""
    started = time.monotonic()
    try:
        resp = (session or requests).get(url, timeout=timeout, verify=verify, allow_redirects=True,
                                         headers={"User-Agent": USER_AGENT, "Accept": "application/json, */*"})
    except requests.exceptions.Timeout:
        return False, f"timeout after {timeout:g}s", None
    except requests.exceptions.SSLError as exc:
        return False, f"TLS error: {str(exc)[:120]}", None
    except requests.exceptions.ConnectionError:
        return False, "connection failed (refused / unreachable / DNS)", None
    except requests.RequestException as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:120]}", None
    latency = int((time.monotonic() - started) * 1000)
    if not 200 <= resp.status_code < 300:
        return False, f"HTTP {resp.status_code} {resp.reason or ''}".strip(), latency
    try:
        body = resp.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        for key in ("status", "state", "health", "healthy", "ok"):
            if key in body and not isinstance(body[key], (dict, list)):
                state = str(body[key]).strip().lower()
                if state in BAD_STATES:
                    return False, f"HTTP {resp.status_code} but body reports {key}={body[key]!r}", latency
                break
    return True, f"HTTP {resp.status_code}", latency


def _duration(since: str | None) -> str:
    start = parse_date(since)
    if not start:
        return "unknown"
    secs = int((datetime.now(timezone.utc) - start).total_seconds())
    if secs < 90:
        return f"{secs}s"
    if secs < 5400:
        return f"{secs // 60}m"
    return f"{secs // 3600}h {secs % 3600 // 60}m"


def run_health_checks(db: DB, notifier, cfg, session=None, only: int | None = None) -> list[dict]:
    """Probe every component with a health URL; alert on failure and recovery."""
    s = db.settings()
    threshold = max(1, int(s["health_fail_threshold"]))
    reminder = int(s["health_reminder_minutes"])
    results = []
    for comp in db.components():
        if not comp["health_url"] or not comp["health_enabled"] or (only and comp["id"] != only):
            continue
        ok, detail, latency = probe(comp["health_url"], timeout=float(s["health_timeout_seconds"]),
                                    verify=bool(int(s["health_verify_tls"])), session=session)
        now = now_iso()
        label = f"{comp['name']} {comp['version']}"
        base = [["Component", label], ["Endpoint", comp["health_url"]]]
        link = cfg.public_url or ""
        if ok:
            if comp["health_status"] == "down" and comp["health_notified_at"]:
                notifier.notify({
                    "kind": "health_up", "severity": "OK", "title": f"Recovered: {comp['name']} is healthy again",
                    "summary": f"Health check passes again after {_duration(comp['health_since'])} of downtime.",
                    "fields": base + [["Result", detail + (f" in {latency} ms" if latency is not None else "")]],
                    "link": link})
            since = comp["health_since"] if comp["health_status"] == "up" else now
            db.x("UPDATE components SET health_status='up', health_detail=?, health_checked_at=?, health_since=?,"
                 " health_failures=0, health_notified_at=NULL, health_latency_ms=? WHERE id=?",
                 (detail, now, since, latency, comp["id"]))
        else:
            failures = comp["health_failures"] + 1
            was_down = comp["health_status"] == "down"
            is_down = failures >= threshold
            since = comp["health_since"] if was_down else now
            notified = comp["health_notified_at"]
            if is_down:
                last = parse_date(notified)
                due = last is None or (reminder > 0 and
                                       datetime.now(timezone.utc) - last >= timedelta(minutes=reminder))
                if due:
                    first = last is None
                    notifier.notify({
                        "kind": "health_down", "severity": "DOWN",
                        "title": (f"Health check failed: {comp['name']}" if first
                                  else f"Still down: {comp['name']}"),
                        "summary": (f"{label} failed its health check." if first else
                                    f"{label} has been failing its health check for {_duration(since)}."),
                        "fields": base + [["Failure", detail], ["Consecutive failures", str(failures)]],
                        "link": link})
                    notified = now
            status = "down" if is_down else comp["health_status"]
            db.x("UPDATE components SET health_status=?, health_detail=?, health_checked_at=?, health_since=?,"
                 " health_failures=?, health_notified_at=?, health_latency_ms=? WHERE id=?",
                 (status, detail, now, since if is_down else comp["health_since"], failures, notified,
                  latency, comp["id"]))
        results.append({"id": comp["id"], "name": comp["name"], "ok": ok, "detail": detail})
        log.log(logging.DEBUG if ok else logging.WARNING, "health %s: %s (%s)", comp["name"],
                "up" if ok else "FAIL", detail)
    return results
