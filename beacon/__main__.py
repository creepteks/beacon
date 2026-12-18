"""CLI: python3 -m beacon [run|scan|health|test-notify|add|list]"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from .config import Config, load_env_file
from .daemon import App
from .db import DB
from .health import normalize_health_url, run_health_checks
from .notify import Notifier
from .scanner import run_scan


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="beacon", description="CVE & health watchtower for your stack")
    p.add_argument("--env-file", help="load KEY=VALUE settings from this file (existing env wins)")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("run", help="run the daemon (scheduler + dashboard) [default]")
    sub.add_parser("scan", help="run one CVE scan now and exit")
    sub.add_parser("health", help="run one round of health checks and exit")
    sub.add_parser("test-notify", help="send a test message to Telegram and Discord")
    sub.add_parser("list", help="list stack components")
    a = sub.add_parser("add", help="add a stack component")
    a.add_argument("name")
    a.add_argument("version")
    a.add_argument("--cpe", default="", help="vendor:product (NVD CPE), e.g. f5:nginx")
    a.add_argument("--ecosystem", default="", help="OSV ecosystem, e.g. PyPI, npm, Maven, Go")
    a.add_argument("--package", default="", help="package name in that ecosystem (default: name)")
    a.add_argument("--health-url", default="", help="base URL (=> /api/health) or full health URL")
    args = p.parse_args(argv)

    if args.env_file:
        load_env_file(args.env_file)
    cfg = Config.from_env()
    logging.basicConfig(level=getattr(logging, cfg.log_level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    cmd = args.cmd or "run"
    if cmd == "run":
        App(cfg).run_forever()
        return 0
    db = DB(cfg.db_path)
    notifier = Notifier(cfg, db)
    if cmd == "scan":
        result = run_scan(db, cfg, notifier)
        print(json.dumps(result, indent=2))
        return 0 if result.get("status") == "ok" else 1
    if cmd == "health":
        results = run_health_checks(db, notifier, cfg)
        print(json.dumps(results, indent=2))
        return 0 if all(r["ok"] for r in results) else 1
    if cmd == "test-notify":
        nid = notifier.notify({"kind": "test", "severity": "INFO", "title": "Beacon test notification",
                               "summary": "If you can read this, the channel is wired up correctly.",
                               "fields": [], "link": cfg.public_url})
        row = db.one("SELECT telegram_status, telegram_error, discord_status, discord_error"
                     " FROM notifications WHERE id=?", (nid,))
        print(json.dumps(row, indent=2))
        return 0 if "failed" not in (row["telegram_status"], row["discord_status"]) else 1
    if cmd == "add":
        cid = db.add_component({"name": args.name, "version": args.version, "cpe": args.cpe,
                                "ecosystem": args.ecosystem, "package": args.package,
                                "health_url": normalize_health_url(args.health_url)})
        print(f"added component #{cid}: {args.name} {args.version}")
        return 0
    if cmd == "list":
        for c in db.components():
            print(f"#{c['id']:<3} {c['name']:<24} {c['version']:<14} health={c['health_status']:<8} {c['health_url']}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
