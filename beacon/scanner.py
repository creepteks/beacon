"""One CVE scan: every enabled source x every component -> findings -> alerts."""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone

from . import cvss
from .db import DB, now_iso
from .sources import CHECKERS, Context, Http, Skip, SourceError, fetch_kev, parse_date

log = logging.getLogger("beacon.scanner")
_scan_lock = threading.Lock()
MAX_ITEMS = 10


def _upsert(db: DB, comp: dict, src_name: str, v: dict) -> tuple[int, bool]:
    """Insert or merge a finding. Returns (finding id, is_new)."""
    now = now_iso()
    row = db.one("SELECT * FROM findings WHERE component_id=? AND vuln_id=?", (comp["id"], v["vuln_id"]))
    if not row:
        fid = db.x(
            "INSERT INTO findings(component_id, vuln_id, aliases, title, description, severity, score, url,"
            " published, sources, confidence, kev, kev_added, component_version, first_seen, last_seen)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (comp["id"], v["vuln_id"], json.dumps(v.get("aliases") or []), v.get("title") or "",
             (v.get("description") or "")[:6000], v.get("severity") or "UNKNOWN", v.get("score"),
             v.get("url") or "", v.get("published"), json.dumps([src_name]), v.get("confidence", "confirmed"),
             int(bool(v.get("kev"))), v.get("kev_added"), comp["version"], now, now))
        return fid, True
    srcs = json.loads(row["sources"])
    if src_name not in srcs:
        srcs.append(src_name)
    aliases = sorted(set(json.loads(row["aliases"])) | set(v.get("aliases") or []))
    better = cvss.rank(v.get("severity")) > 0 and (row["severity"] == "UNKNOWN" or
                                                    (row["score"] is None and v.get("score") is not None))
    confidence = "confirmed" if "confirmed" in (row["confidence"], v.get("confidence")) else "possible"
    reopened = row["status"] == "resolved"
    db.x("UPDATE findings SET sources=?, aliases=?, severity=?, score=?, confidence=?, last_seen=?,"
         " component_version=?, status=?, title=CASE WHEN title='' THEN ? ELSE title END,"
         " published=COALESCE(published, ?), kev=MAX(kev, ?), kev_added=COALESCE(kev_added, ?) WHERE id=?",
         (json.dumps(srcs), json.dumps(aliases), v["severity"] if better else row["severity"],
          v.get("score") if better else row["score"], confidence, now, comp["version"],
          "open" if reopened else row["status"], v.get("title") or "", v.get("published"),
          int(bool(v.get("kev"))), v.get("kev_added"), row["id"]))
    return row["id"], reopened


def _item(f: dict) -> dict:
    return {"id": f["vuln_id"], "url": f["url"], "severity": f["severity"], "score": f["score"],
            "text": f["title"] or f["description"], "kev": bool(f["kev"]),
            "unverified": f["confidence"] != "confirmed"}


def _sort_key(f: dict):
    return (-int(bool(f["kev"])), -cvss.rank(f["severity"]), -(f["score"] or 0), f["vuln_id"])


def run_scan(db: DB, cfg, notifier, http: Http | None = None, only_component: int | None = None) -> dict:
    """Run a full scan. Returns a summary dict. Only one scan runs at a time."""
    if not _scan_lock.acquire(blocking=False):
        return {"status": "busy"}
    scan_id = db.x("INSERT INTO scans(started) VALUES(?)", (now_iso(),))
    errors: list[str] = []
    new_total = 0
    try:
        settings = db.settings()
        ctx = Context(http=http or Http(), cfg=cfg, recent_days=int(settings["recent_days"]))
        sources = db.sources(enabled_only=True)
        per_comp = [s for s in sources if s["type"] in CHECKERS]
        kev_sources = [s for s in sources if s["type"] == "kev"]
        status: dict[int, dict] = {s["id"]: {"ok": 0, "err": "", "skip": ""} for s in sources}
        comps = [c for c in db.components() if not only_component or c["id"] == only_component]
        new_by_comp: dict[int, list[int]] = {}
        baseline = {c["id"]: c["last_scanned"] is None for c in comps}

        for comp in comps:
            seen: set[str] = set()
            complete: set[str] = set()
            for src in per_comp:
                try:
                    result = CHECKERS[src["type"]](src, comp, ctx)
                except Skip as exc:
                    status[src["id"]]["skip"] = str(exc)
                    continue
                except SourceError as exc:
                    status[src["id"]]["err"] = f"{comp['name']}: {exc}"
                    errors.append(f"{src['name']} / {comp['name']}: {exc}")
                    log.warning("source %s failed for %s: %s", src["name"], comp["name"], exc)
                    continue
                except Exception as exc:  # a broken source must never kill the daemon
                    status[src["id"]]["err"] = f"{comp['name']}: {type(exc).__name__}: {exc}"
                    errors.append(f"{src['name']} / {comp['name']}: {type(exc).__name__}: {exc}")
                    log.exception("source %s crashed for %s", src["name"], comp["name"])
                    continue
                status[src["id"]]["ok"] += 1
                if result.complete:
                    complete.add(src["name"])
                for v in result.vulns:
                    if not v.get("vuln_id"):
                        continue
                    seen.add(v["vuln_id"])
                    fid, is_new = _upsert(db, comp, src["name"], v)
                    if is_new:
                        new_by_comp.setdefault(comp["id"], []).append(fid)
            # auto-resolve: a version-matched finding that every source which
            # reported it no longer returns (typically after an upgrade)
            for f in db.findings(comp["id"]):
                if (f["status"] != "resolved" and f["confidence"] == "confirmed" and f["vuln_id"] not in seen
                        and f["sources"] and set(f["sources"]) <= complete):
                    db.x("UPDATE findings SET status='resolved', last_seen=? WHERE id=?", (now_iso(), f["id"]))
            db.x("UPDATE components SET last_scanned=? WHERE id=?", (now_iso(), comp["id"]))

        # known-exploited enrichment
        kev_new: list[int] = []
        for src in kev_sources:
            try:
                catalog = fetch_kev(src, ctx)
            except Exception as exc:
                status[src["id"]]["err"] = str(exc)
                errors.append(f"{src['name']}: {exc}")
                continue
            status[src["id"]]["ok"] += 1
            for f in db.q("SELECT id, vuln_id, aliases FROM findings WHERE kev=0"):
                ids = [f["vuln_id"].upper()] + [a.upper() for a in json.loads(f["aliases"])]
                hit = next((catalog[i] for i in ids if i in catalog), None)
                if hit:
                    db.x("UPDATE findings SET kev=1, kev_added=? WHERE id=?", (hit.get("dateAdded"), f["id"]))
                    kev_new.append(f["id"])

        for sid, st in status.items():
            state = "error" if st["err"] else "ok" if st["ok"] else "skipped" if st["skip"] else "ok"
            detail = st["err"] or (st["skip"] if state == "skipped" else "")
            if only_component and not st["ok"] and not st["err"]:
                continue  # a single-component scan says nothing about sources it did not use
            db.x("UPDATE sources SET last_checked=?, last_status=?, last_error=? WHERE id=?",
                 (now_iso(), state, detail[:500], sid))

        # ------------------------------------------------------ notifications
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(settings["recent_days"]))
        min_rank = cvss.rank(settings["notify_min_severity"])
        fresh = {fid for ids in new_by_comp.values() for fid in ids}
        by_id = {f["id"]: f for f in db.findings()}
        link = cfg.public_url or ""

        def wanted(f: dict) -> bool:
            if f["confidence"] != "confirmed" and not int(settings["notify_unverified"]):
                return False
            if f["kev"]:
                return True
            return cvss.rank(f["severity"]) >= min_rank or f["severity"] == "UNKNOWN"

        def is_recent(f: dict) -> bool:
            pub = parse_date(f["published"])
            return bool(f["kev"]) or pub is None or pub >= cutoff

        for comp in comps:
            new = [by_id[i] for i in new_by_comp.get(comp["id"], []) if i in by_id]
            new_total += len(new)
            recent = sorted([f for f in new if is_recent(f) and wanted(f)], key=_sort_key)
            older = [f for f in new if not is_recent(f)]
            if not recent and not (baseline[comp["id"]] and older):
                continue
            label = f"{comp['name']} {comp['version']}"
            worst = max(new, key=lambda f: cvss.rank(f["severity"]))["severity"]
            if recent:
                title = f"{len(recent)} new CVE{'s' if len(recent) != 1 else ''} affecting {label}"
                summary = "Newly published vulnerabilities match a component in your stack."
                if older:
                    summary += f" {len(older)} older CVE(s) also affect this version (see dashboard)."
                shown, more = recent[:MAX_ITEMS], max(0, len(recent) - MAX_ITEMS)
            else:
                title = f"Baseline: {len(older)} known CVE{'s' if len(older) != 1 else ''} affect {label}"
                summary = (f"First scan of this component/version. None were published in the last "
                           f"{settings['recent_days']} days; the most severe are listed.")
                ranked = sorted(older, key=_sort_key)
                shown, more = ranked[:5], max(0, len(ranked) - 5)
            counts = {}
            for f in new:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            breakdown = ", ".join(f"{counts[s]} {s.lower()}" for s in reversed(cvss.SEVERITIES) if counts.get(s))
            fields = [["Component", label], ["Severity", breakdown]]
            loose = len([f for f in new if f["confidence"] != "confirmed"])
            if loose:
                fields.append(["Match", f"{len(new) - loose} version-confirmed, {loose} version unverified"])
            notifier.notify({"kind": "cve", "severity": worst, "title": title, "summary": summary,
                             "fields": fields,
                             "items": [_item(f) for f in shown], "more": more, "link": link})
            db.x(f"UPDATE findings SET notified_at=? WHERE id IN ({','.join('?' * len(new))})",
                 (now_iso(), *[f["id"] for f in new]))

        # findings we already knew about that just landed on the KEV list
        kev_old = [by_id[i] for i in kev_new if i in by_id and i not in fresh and by_id[i]["status"] != "resolved"]
        if kev_old:
            kev_old.sort(key=_sort_key)
            notifier.notify({
                "kind": "kev", "severity": "CRITICAL",
                "title": f"{len(kev_old)} stack CVE{'s' if len(kev_old) != 1 else ''} now known to be exploited",
                "summary": "CISA added these to the Known Exploited Vulnerabilities catalog. Prioritise patching.",
                "fields": [["Components", ", ".join(sorted({f['component_name'] for f in kev_old}))]],
                "items": [{**_item(f), "text": f"{f['component_name']} {f['current_version']}: {f['title']}"}
                          for f in kev_old[:MAX_ITEMS]],
                "more": max(0, len(kev_old) - MAX_ITEMS), "link": link})
        result = {"status": "error" if errors else "ok", "new_findings": new_total, "errors": errors,
                  "components": len(comps)}
    except Exception as exc:
        log.exception("scan crashed")
        errors.append(f"{type(exc).__name__}: {exc}")
        result = {"status": "error", "new_findings": new_total, "errors": errors}
    finally:
        db.x("UPDATE scans SET finished=?, status=?, new_findings=?, errors=? WHERE id=?",
             (now_iso(), "error" if errors else "ok", new_total, json.dumps(errors[:50]), scan_id))
        _scan_lock.release()
    log.info("scan finished: %s new finding(s), %s error(s)", new_total, len(errors))
    return result


def scan_running() -> bool:
    return _scan_lock.locked()
