"""Dashboard + JSON API (stdlib http.server, no framework needed)."""
from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__, cvss, versions
from .db import DEFAULT_SETTINGS, SOURCE_TYPES, now_iso
from .health import normalize_health_url
from .scanner import scan_running
from .sources import Context, Http, SourceError, suggest_cpe

log = logging.getLogger("beacon.web")
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_BODY = 256 * 1024


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _text(data: dict, key: str, limit: int = 300, default: str = "") -> str:
    value = data.get(key, default)
    if value is None:
        value = default
    if not isinstance(value, (str, int, float)):
        raise ApiError(400, f"'{key}' must be a string")
    return str(value).strip()[:limit]


def clean_component(data: dict, partial: bool = False) -> dict:
    out = {}
    for key, limit in (("name", 120), ("version", 80), ("cpe", 200), ("ecosystem", 60),
                       ("package", 200), ("notes", 500), ("health_url", 500)):
        if key in data or not partial:
            out[key] = _text(data, key, limit)
    if "name" in out and not out["name"]:
        raise ApiError(400, "component name is required")
    if "version" in out and not out["version"]:
        raise ApiError(400, "current version is required")
    if out.get("cpe"):
        cpe = versions.parse_cpe(out["cpe"])
        if not cpe:
            raise ApiError(400, "CPE must look like 'vendor:product' or 'cpe:2.3:a:vendor:product'")
        out["cpe"] = f"cpe:2.3:{cpe['part']}:{cpe['vendor']}:{cpe['product']}"
    if out.get("health_url"):
        try:
            out["health_url"] = normalize_health_url(out["health_url"])
        except ValueError as exc:
            raise ApiError(400, str(exc)) from None
    if "health_enabled" in data or not partial:
        out["health_enabled"] = 1 if data.get("health_enabled", True) else 0
    return out


def clean_source(data: dict, partial: bool = False) -> dict:
    out = {}
    if "name" in data or not partial:
        out["name"] = _text(data, "name", 120)
        if not out["name"]:
            raise ApiError(400, "source name is required")
    if "type" in data or not partial:
        out["type"] = _text(data, "type", 20).lower()
        if out["type"] not in SOURCE_TYPES:
            raise ApiError(400, f"type must be one of: {', '.join(SOURCE_TYPES)}")
    if "url" in data or not partial:
        out["url"] = _text(data, "url", 1000)
        parts = urlsplit(out["url"])
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ApiError(400, "source URL must start with http:// or https://")
    if "enabled" in data or not partial:
        out["enabled"] = 1 if data.get("enabled", True) else 0
    return out


def build_state(app) -> dict:
    db = app.db
    comps = db.components()
    findings = db.findings()
    blank = lambda: {**{s: 0 for s in cvss.SEVERITIES}, "kev": 0, "unverified": 0}  # noqa: E731
    per: dict[int, dict] = {}
    totals = {s: 0 for s in cvss.SEVERITIES}
    kev_open = unverified = 0
    for f in findings:
        f["description"] = f["description"][:1200]
        if f["status"] != "open":
            continue
        c = per.setdefault(f["component_id"], blank())
        if f["kev"]:
            c["kev"] += 1
            kev_open += 1
        if f["confidence"] != "confirmed":
            # keyword-only matches are listed for review but do not drive the
            # severity counters / posture: their affected versions are unknown
            c["unverified"] += 1
            unverified += 1
            continue
        c[f["severity"]] += 1
        totals[f["severity"]] += 1
    out_comps = []
    for c in comps:
        counts = per.get(c["id"], blank())
        worst = next((s for s in reversed(cvss.SEVERITIES) if counts[s]), "NONE")
        open_total = sum(counts[s] for s in cvss.SEVERITIES)
        out_comps.append({**c, "counts": counts, "worst": worst, "open": open_total})
    down = [c for c in comps if c["health_status"] == "down"]
    monitored = [c for c in comps if c["health_url"] and c["health_enabled"]]
    if kev_open or totals["CRITICAL"] or down:
        posture = "critical"
    elif totals["HIGH"]:
        posture = "at-risk"
    elif totals["MEDIUM"] or totals["LOW"] or totals["UNKNOWN"] or unverified:
        posture = "attention"
    elif not comps:
        posture = "empty"
    else:
        posture = "secure"
    last_scan = db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")
    if last_scan:
        last_scan["errors"] = json.loads(last_scan["errors"])
    notes = db.q("SELECT id, kind, title, created_at, telegram_status, telegram_error, discord_status,"
                 " discord_error, attempts FROM notifications ORDER BY id DESC LIMIT 50")
    return {
        "version": __version__, "now": now_iso(), "posture": posture,
        "summary": {"components": len(comps), "open": sum(totals.values()), "by_severity": totals,
                    "kev": kev_open, "unverified": unverified, "health_down": len(down),
                    "health_monitored": len(monitored),
                    "health_up": len([c for c in monitored if c["health_status"] == "up"])},
        "components": out_comps, "findings": findings, "sources": db.sources(),
        "source_types": SOURCE_TYPES, "notifications": notes, "settings": db.settings(),
        "channels": app.notifier.channels(), "scan": {"running": scan_running(), "last": last_scan},
    }


ROUTES = []


def route(method: str, pattern: str):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), fn))
        return fn
    return deco


@route("GET", r"/api/health")
def _health(app, req, m, body):
    return {"status": "ok", "service": "beacon", "version": __version__}


@route("GET", r"/api/state")
def _state(app, req, m, body):
    return build_state(app)


@route("GET", r"/api/components")
def _components(app, req, m, body):
    return app.db.components()


@route("POST", r"/api/components")
def _component_add(app, req, m, body):
    cid = app.db.add_component(clean_component(body))
    app.trigger_scan(cid)
    app.trigger_health()
    return app.db.component(cid)


@route("PUT", r"/api/components/(\d+)")
def _component_update(app, req, m, body):
    cid = int(m.group(1))
    old = app.db.component(cid)
    if not old:
        raise ApiError(404, "component not found")
    app.db.update_component(cid, clean_component(body, partial=True))
    new = app.db.component(cid)
    if new["last_scanned"] is None:
        app.trigger_scan(cid)
    app.trigger_health()
    return new


@route("DELETE", r"/api/components/(\d+)")
def _component_delete(app, req, m, body):
    app.db.delete_component(int(m.group(1)))
    return {"ok": True}


@route("GET", r"/api/sources")
def _sources(app, req, m, body):
    return app.db.sources()


@route("POST", r"/api/sources")
def _source_add(app, req, m, body):
    s = clean_source(body)
    if app.db.one("SELECT id FROM sources WHERE name=?", (s["name"],)):
        raise ApiError(409, "a source with this name already exists")
    sid = app.db.x("INSERT INTO sources(name, type, url, enabled, created_at) VALUES(?,?,?,?,?)",
                   (s["name"], s["type"], s["url"], s["enabled"], now_iso()))
    return app.db.one("SELECT * FROM sources WHERE id=?", (sid,))


@route("POST", r"/api/sources/restore-defaults")
def _source_defaults(app, req, m, body):
    return {"added": app.db.seed_default_sources()}


@route("PUT", r"/api/sources/(\d+)")
def _source_update(app, req, m, body):
    sid = int(m.group(1))
    old = app.db.one("SELECT * FROM sources WHERE id=?", (sid,))
    if not old:
        raise ApiError(404, "source not found")
    s = {**old, **clean_source(body, partial=True)}
    if app.db.one("SELECT id FROM sources WHERE name=? AND id<>?", (s["name"], sid)):
        raise ApiError(409, "a source with this name already exists")
    app.db.x("UPDATE sources SET name=?, type=?, url=?, enabled=? WHERE id=?",
             (s["name"], s["type"], s["url"], s["enabled"], sid))
    return app.db.one("SELECT * FROM sources WHERE id=?", (sid,))


@route("DELETE", r"/api/sources/(\d+)")
def _source_delete(app, req, m, body):
    app.db.x("DELETE FROM sources WHERE id=?", (int(m.group(1)),))
    return {"ok": True}


@route("POST", r"/api/findings/(\d+)/status")
def _finding_status(app, req, m, body):
    status = _text(body, "status", 20)
    if status not in ("open", "acknowledged", "resolved"):
        raise ApiError(400, "status must be open, acknowledged or resolved")
    if not app.db.x("UPDATE findings SET status=? WHERE id=?", (status, int(m.group(1)))):
        raise ApiError(404, "finding not found")
    return {"ok": True}


@route("PUT", r"/api/settings")
def _settings(app, req, m, body):
    limits = {"scan_interval_minutes": (5, 10080), "health_interval_seconds": (5, 86400),
              "health_timeout_seconds": (1, 120), "health_fail_threshold": (1, 100),
              "health_reminder_minutes": (0, 10080), "recent_days": (1, 119),
              "health_verify_tls": (0, 1), "notify_unverified": (0, 1)}
    for key, value in body.items():
        if key not in DEFAULT_SETTINGS:
            raise ApiError(400, f"unknown setting '{key}'")
        if key == "notify_min_severity":
            value = str(value).upper()
            if value not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                raise ApiError(400, "notify_min_severity must be LOW, MEDIUM, HIGH or CRITICAL")
        else:
            try:
                value = int(value)
            except (TypeError, ValueError):
                raise ApiError(400, f"'{key}' must be a number") from None
            lo, hi = limits[key]
            if not lo <= value <= hi:
                raise ApiError(400, f"'{key}' must be between {lo} and {hi}")
        app.db.set_setting(key, value)
    app.wake()
    return app.db.settings()


@route("POST", r"/api/scan")
def _scan(app, req, m, body):
    if scan_running():
        return {"started": False, "reason": "a scan is already running"}
    app.trigger_scan()
    return {"started": True}


@route("POST", r"/api/health-check")
def _health_check(app, req, m, body):
    app.trigger_health()
    return {"started": True}


@route("POST", r"/api/notify/test")
def _notify_test(app, req, m, body):
    nid = app.notifier.notify({
        "kind": "test", "severity": "INFO", "title": "Beacon test notification",
        "summary": "If you can read this, the channel is wired up correctly.",
        "fields": [["Sent at", now_iso()]], "link": app.cfg.public_url})
    return app.db.one("SELECT id, telegram_status, telegram_error, discord_status, discord_error"
                      " FROM notifications WHERE id=?", (nid,))


@route("GET", r"/api/cpe-suggest")
def _cpe_suggest(app, req, m, body):
    q = (parse_qs(urlsplit(req.path).query).get("q") or [""])[0].strip()[:80]
    if len(q) < 2:
        raise ApiError(400, "query too short")
    try:
        return suggest_cpe(q, Context(http=app.http or Http(), cfg=app.cfg))
    except SourceError as exc:
        raise ApiError(502, f"NVD CPE lookup failed: {exc}") from None


class Handler(BaseHTTPRequestHandler):
    server_version = "Beacon"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    app = None

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, data):
        self._send(status, json.dumps(data).encode(), "application/json; charset=utf-8")

    def _authorized(self) -> bool:
        cfg = self.app.cfg
        if not cfg.auth_password:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(header[6:]).decode("utf-8").partition(":")
            except Exception:
                return False
            return hmac.compare_digest(user.encode(), (cfg.auth_user or "soc").encode()) and \
                hmac.compare_digest(pw.encode(), cfg.auth_password.encode())
        return False

    def _handle(self):
        path = urlsplit(self.path).path
        method = "GET" if self.command == "HEAD" else self.command
        try:
            if path == "/api/health" and method == "GET":   # unauthenticated liveness probe
                return self._json(200, _health(self.app, self, None, None))
            if not self._authorized():
                return self._send(401, b"authentication required", "text/plain",
                                  {"WWW-Authenticate": 'Basic realm="Beacon"'})
            if method == "GET" and path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), "rb") as fh:
                    return self._send(200, fh.read(), "text/html; charset=utf-8", {
                        "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                   "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                                   "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
            body = {}
            if method in ("POST", "PUT", "DELETE"):
                # JSON-only writes: a cross-site form cannot send this content
                # type without a CORS preflight, which we never approve.
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    raise ApiError(413, "request body too large")
                raw = self.rfile.read(length) if length else b""
                ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if ctype != "application/json":
                    raise ApiError(415, "Content-Type must be application/json")
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    raise ApiError(400, "invalid JSON body") from None
                if not isinstance(body, dict):
                    raise ApiError(400, "JSON body must be an object")
            for m_, pattern, fn in ROUTES:
                match = pattern.match(path)
                if match and m_ == method:
                    return self._json(200, fn(self.app, self, match, body))
            raise ApiError(404, "not found")
        except ApiError as exc:
            self._json(exc.status, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("request failed: %s %s", self.command, path)
            self._json(500, {"error": "internal error"})

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _handle


def make_server(app) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer((app.cfg.host, app.cfg.port), handler)
    server.daemon_threads = True
    return server
