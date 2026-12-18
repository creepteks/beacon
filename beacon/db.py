"""SQLite persistence. One shared connection guarded by a lock (WAL mode)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    cpe TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT '',
    package TEXT NOT NULL DEFAULT '',
    health_url TEXT NOT NULL DEFAULT '',
    health_enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    health_status TEXT NOT NULL DEFAULT 'unknown',
    health_detail TEXT NOT NULL DEFAULT '',
    health_checked_at TEXT,
    health_since TEXT,
    health_failures INTEGER NOT NULL DEFAULT 0,
    health_notified_at TEXT,
    health_latency_ms INTEGER,
    last_scanned TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 0,
    last_checked TEXT,
    last_status TEXT NOT NULL DEFAULT 'never',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    component_id INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    aliases TEXT NOT NULL DEFAULT '[]',
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'UNKNOWN',
    score REAL,
    url TEXT NOT NULL DEFAULT '',
    published TEXT,
    sources TEXT NOT NULL DEFAULT '[]',
    confidence TEXT NOT NULL DEFAULT 'confirmed',
    kev INTEGER NOT NULL DEFAULT 0,
    kev_added TEXT,
    component_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    notified_at TEXT,
    UNIQUE(component_id, vuln_id)
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    telegram_status TEXT NOT NULL DEFAULT 'pending',
    telegram_error TEXT NOT NULL DEFAULT '',
    discord_status TEXT NOT NULL DEFAULT 'pending',
    discord_error TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started TEXT NOT NULL,
    finished TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    new_findings INTEGER NOT NULL DEFAULT 0,
    errors TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

# Sources seeded on cold start (empty database). The SOC can edit, disable,
# delete or add to these from the dashboard / API.
DEFAULT_SOURCES = [
    {"name": "NVD (NIST)", "type": "nvd",
     "url": "https://services.nvd.nist.gov/rest/json/cves/2.0"},
    {"name": "OSV.dev", "type": "osv",
     "url": "https://api.osv.dev/v1/query"},
    {"name": "GitHub Advisory Database", "type": "ghsa",
     "url": "https://api.github.com/advisories"},
    # the official cisa.gov URL answers 403 to non-browser clients, so the
    # default is CISA's own GitHub mirror of the same catalog
    {"name": "CISA KEV (known exploited)", "type": "kev",
     "url": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"},
]

SOURCE_TYPES = {
    "nvd": "NVD CVE API 2.0 (CPE + version match, keyword fallback)",
    "osv": "OSV.dev query API (ecosystem package + version)",
    "ghsa": "GitHub global security advisories API (ecosystem package + version)",
    "kev": "CISA Known Exploited Vulnerabilities JSON catalog (flags findings)",
    "feed": "Any RSS/Atom advisory feed (keyword match on component name)",
}

DEFAULT_SETTINGS = {
    "scan_interval_minutes": 120,     # NVD asks for automated polling <= once / 2 h
    "health_interval_seconds": 60,
    "health_timeout_seconds": 5,
    "health_fail_threshold": 1,       # consecutive failures before alerting
    "health_reminder_minutes": 60,    # re-alert while still down (0 = never)
    "health_verify_tls": 1,
    "recent_days": 30,                # a CVE published within N days is "recent"
    "notify_min_severity": "LOW",     # LOW | MEDIUM | HIGH | CRITICAL
    "notify_unverified": 1,           # alert on keyword-only (version unverified) matches
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DB:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
        self.cold_start = self._seed()

    # ------------------------------------------------------------ primitives
    def q(self, sql: str, args=()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args).fetchall()]

    def one(self, sql: str, args=()) -> dict | None:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args=()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, args)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    def close(self):
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------- cold start
    def _seed(self) -> bool:
        """Seed default sources exactly once (first start with an empty DB)."""
        if self.one("SELECT value FROM settings WHERE key='seeded'"):
            return False
        self.seed_default_sources()
        self.x("INSERT INTO settings(key, value) VALUES('seeded', '1')")
        return True

    def seed_default_sources(self) -> int:
        added = 0
        for s in DEFAULT_SOURCES:
            if self.one("SELECT id FROM sources WHERE name=? OR (type=? AND url=?)",
                        (s["name"], s["type"], s["url"])):
                continue
            self.x("INSERT INTO sources(name, type, url, enabled, is_default, created_at) VALUES(?,?,?,?,1,?)",
                   (s["name"], s["type"], s["url"], 1, now_iso()))
            added += 1
        return added

    # --------------------------------------------------------------- settings
    def settings(self) -> dict:
        out = dict(DEFAULT_SETTINGS)
        for row in self.q("SELECT key, value FROM settings"):
            if row["key"] in DEFAULT_SETTINGS:
                default = DEFAULT_SETTINGS[row["key"]]
                try:
                    out[row["key"]] = type(default)(row["value"]) if not isinstance(default, str) else row["value"]
                except ValueError:
                    pass
        return out

    def set_setting(self, key: str, value) -> None:
        self.x("INSERT INTO settings(key, value) VALUES(?, ?) "
               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))

    # ------------------------------------------------------------- components
    def components(self) -> list[dict]:
        return self.q("SELECT * FROM components ORDER BY name COLLATE NOCASE, id")

    def component(self, cid: int) -> dict | None:
        return self.one("SELECT * FROM components WHERE id=?", (cid,))

    def add_component(self, c: dict) -> int:
        ts = now_iso()
        return self.x(
            "INSERT INTO components(name, version, cpe, ecosystem, package, health_url, health_enabled, notes,"
            " created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (c["name"], c["version"], c.get("cpe", ""), c.get("ecosystem", ""), c.get("package", ""),
             c.get("health_url", ""), int(c.get("health_enabled", 1)), c.get("notes", ""), ts, ts))

    def update_component(self, cid: int, c: dict) -> None:
        old = self.component(cid)
        if not old:
            return
        merged = {**old, **c}
        rescan = any(old[k] != merged[k] for k in ("name", "version", "cpe", "ecosystem", "package"))
        self.x("UPDATE components SET name=?, version=?, cpe=?, ecosystem=?, package=?, health_url=?,"
               " health_enabled=?, notes=?, updated_at=?, last_scanned=? WHERE id=?",
               (merged["name"], merged["version"], merged["cpe"], merged["ecosystem"], merged["package"],
                merged["health_url"], int(merged["health_enabled"]), merged["notes"], now_iso(),
                None if rescan else old["last_scanned"], cid))
        if old["health_url"] != merged["health_url"] or not int(merged["health_enabled"]):
            self.x("UPDATE components SET health_status='unknown', health_detail='', health_failures=0,"
                   " health_since=NULL, health_notified_at=NULL, health_latency_ms=NULL WHERE id=?", (cid,))

    def delete_component(self, cid: int) -> None:
        self.x("DELETE FROM components WHERE id=?", (cid,))

    # ---------------------------------------------------------------- sources
    def sources(self, enabled_only: bool = False) -> list[dict]:
        sql = "SELECT * FROM sources" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY id"
        return self.q(sql)

    # --------------------------------------------------------------- findings
    def findings(self, component_id: int | None = None) -> list[dict]:
        sql = ("SELECT f.*, c.name AS component_name, c.version AS current_version FROM findings f"
               " JOIN components c ON c.id=f.component_id")
        args = ()
        if component_id is not None:
            sql += " WHERE f.component_id=?"
            args = (component_id,)
        rows = self.q(sql + " ORDER BY f.first_seen DESC, f.id DESC", args)
        for r in rows:
            r["aliases"] = json.loads(r["aliases"])
            r["sources"] = json.loads(r["sources"])
        return rows
