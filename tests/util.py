"""Test helpers: a real local HTTP server that plays NVD/OSV/GitHub/KEV,
Telegram, Discord and the monitored components. No test touches the internet."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from beacon.config import Config
from beacon.db import DB
from beacon.notify import Notifier
from beacon.sources import Http


class MockServer:
    """routes: {(METHOD, path): fn(request_dict) -> (status, body[, headers])}"""

    def __init__(self):
        self.routes = {}
        self.requests = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                parts = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                req = {"method": self.command, "path": parts.path,
                       "query": {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()},
                       "headers": {k.lower(): v for k, v in self.headers.items()},
                       "json": json.loads(raw) if raw else None}
                outer.requests.append(req)
                fn = outer.routes.get((self.command, parts.path))
                res = fn(req) if fn else (404, {"error": "no route"})
                status, body = res[0], res[1]
                headers = res[2] if len(res) > 2 else {}
                data = body if isinstance(body, bytes) else (
                    body.encode() if isinstance(body, str) else json.dumps(body).encode())
                self.send_response(status)
                self.send_header("Content-Type", headers.pop("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _do

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def on(self, method, path, fn):
        self.routes[(method, path)] = fn if callable(fn) else (lambda req, v=fn: v)

    def calls(self, path):
        return [r for r in self.requests if r["path"] == path]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


TOKEN = "123456:TEST-TOKEN"
TG_PATH = f"/bot{TOKEN}/sendMessage"
DC_PATH = "/api/webhooks/42/secret-hook"


def make_env(mock: MockServer, channels: bool = True):
    """(cfg, db, notifier, http) wired to the mock server; in-memory DB."""
    cfg = Config(db_path=":memory:", nvd_delay=0, notify_pause=0, telegram_api_base=mock.url)
    if channels:
        cfg.telegram_token, cfg.telegram_chat_id = TOKEN, "-1001234"
        cfg.discord_webhook_url = mock.url + DC_PATH
        mock.on("POST", TG_PATH, (200, {"ok": True, "result": {"message_id": 1}}))
        mock.on("POST", DC_PATH, (200, {"id": "1"}))
    db = DB(":memory:")
    notifier = Notifier(cfg, db, sleep=lambda s: None)
    return cfg, db, notifier, Http(sleep=lambda s: None)


def point_sources_at(db: DB, mock: MockServer):
    paths = {"nvd": "/nvd", "osv": "/osv", "ghsa": "/ghsa", "kev": "/kev"}
    for s in db.sources():
        db.x("UPDATE sources SET url=? WHERE id=?", (mock.url + paths[s["type"]], s["id"]))


def days_ago(n: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%S.000")


def nvd_cve(cve_id, published, desc="A flaw in nginx resolver.", score=7.7, severity="HIGH",
            matches=None, status="Analyzed", affected=None):
    cve = {"id": cve_id, "published": published, "lastModified": published, "vulnStatus": status,
           "descriptions": [{"lang": "en", "value": desc}], "references": [],
           "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
               "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L",
               "baseScore": score, "baseSeverity": severity}}]} if score is not None else {}}
    if matches is not None:
        cve["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]
    if affected is not None:
        cve["affected"] = affected
    return {"cve": cve}


def nvd_page(items):
    return (200, {"resultsPerPage": len(items), "startIndex": 0, "totalResults": len(items),
                  "format": "NVD_CVE", "version": "2.0", "vulnerabilities": items})


NGINX_RANGE = {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
               "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"}
