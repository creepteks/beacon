"""The Beacon daemon: scheduler threads + dashboard server in one process."""
from __future__ import annotations

import logging
import signal
import threading
import time

from .db import DB
from .health import run_health_checks
from .notify import Notifier
from .scanner import run_scan
from .web import make_server

log = logging.getLogger("beacon.daemon")


class App:
    def __init__(self, cfg, db: DB | None = None, http=None, notifier=None):
        self.cfg = cfg
        self.db = db or DB(cfg.db_path)
        self.http = http
        self.notifier = notifier or Notifier(cfg, self.db)
        self.stop = threading.Event()
        self._scan_wake = threading.Event()
        self._health_wake = threading.Event()
        self._scan_ids: set[int] = set()
        self._scan_all = False
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self.server = None

    # ---- triggers (called from the API)
    def trigger_scan(self, component_id: int | None = None) -> None:
        with self._lock:
            if component_id is None:
                self._scan_all = True
            else:
                self._scan_ids.add(component_id)
        self._scan_wake.set()

    def trigger_health(self) -> None:
        self._health_wake.set()

    def wake(self) -> None:
        """Settings changed: let the loops re-read their intervals."""
        self._scan_wake.set()
        self._health_wake.set()

    # ---- loops
    def _scan_loop(self) -> None:
        next_full = time.monotonic() + 5      # first scan shortly after boot
        while not self.stop.is_set():
            triggered = self._scan_wake.wait(timeout=max(0.0, min(next_full - time.monotonic(), 30)))
            if self.stop.is_set():
                return
            interval = int(self.db.settings()["scan_interval_minutes"]) * 60
            targets: list[int | None] = [None]
            if triggered:
                self._scan_wake.clear()
                with self._lock:
                    explicit = self._scan_all or bool(self._scan_ids)
                    targets = [None] if self._scan_all else sorted(self._scan_ids)
                    self._scan_all, self._scan_ids = False, set()
                if not explicit:              # just a settings change
                    next_full = min(next_full, time.monotonic() + interval)
                    continue
            elif time.monotonic() < next_full:
                continue
            for only in targets:
                try:
                    run_scan(self.db, self.cfg, self.notifier, http=self.http, only_component=only)
                except Exception:
                    log.exception("scan loop error")
            if targets == [None]:
                next_full = time.monotonic() + interval

    def _health_loop(self) -> None:
        while not self.stop.is_set():
            try:
                run_health_checks(self.db, self.notifier, self.cfg)
                self.notifier.retry_failed()
            except Exception:
                log.exception("health loop error")
            self._health_wake.wait(timeout=int(self.db.settings()["health_interval_seconds"]))
            self._health_wake.clear()

    # ---- lifecycle
    def start(self, serve: bool = True) -> None:
        if serve:
            self.server = make_server(self)
            self.cfg.port = self.server.server_address[1]
            self._threads.append(threading.Thread(target=self.server.serve_forever, name="web", daemon=True))
        self._threads.append(threading.Thread(target=self._scan_loop, name="scan", daemon=True))
        self._threads.append(threading.Thread(target=self._health_loop, name="health", daemon=True))
        for t in self._threads:
            t.start()
        ch = self.notifier.channels()
        log.info("beacon up: dashboard http://%s:%s  telegram=%s discord=%s  db=%s%s",
                 self.cfg.host, self.cfg.port, "on" if ch["telegram"] else "off",
                 "on" if ch["discord"] else "off", self.cfg.db_path,
                 "  (cold start: default sources seeded)" if self.db.cold_start else "")
        if self.cfg.host not in ("127.0.0.1", "localhost", "::1") and not self.cfg.auth_password:
            log.warning("dashboard is reachable from the network WITHOUT authentication - "
                        "set BEACON_PASSWORD or put it behind an authenticating reverse proxy")

    def shutdown(self) -> None:
        self.stop.set()
        self.wake()
        if self.server:
            self.server.shutdown()
            self.server.server_close()

    def run_forever(self) -> None:
        # The handler only flips a plain attribute: taking a lock (e.g.
        # Event.set) inside a signal handler can deadlock the main thread.
        self._term = False

        def on_signal(signum, _frame):
            self._term = True
        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)
        self.start()
        while not self._term:
            time.sleep(0.25)
        log.info("shutting down")
        self.shutdown()
