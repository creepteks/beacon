# Beacon

A small CVE and health **watchtower** for a SOC. You tell it what your stack
is made of and which versions you run; it keeps checking public vulnerability
sources, shows the current security state on a dashboard, and alerts the SOC
on **Telegram** and **Discord** when a new CVE affects you or a component's
`/api/health` check fails.

* **Stack inventory** – components + current versions, managed from the dashboard (or API / CLI).
* **Daemon** – one Linux process: scheduler + dashboard. Ships with a systemd unit.
* **Sources** – NVD, OSV.dev, GitHub Advisory Database and CISA KEV are seeded on first start; the SOC can edit, disable, delete and add sources (including any RSS/Atom advisory feed).
* **Alerts** – new CVEs, CVEs that become *known exploited*, failed health checks and recoveries go to Telegram and Discord in the same format.
* **Dashboard** – minimal single page, light/dark/auto theme.

No build step and nothing to `pip install`: Python 3.10+ with the standard
library and `requests` (Debian/Ubuntu: `apt install python3-requests`).

## Quick start

```bash
cd /home/hermes/dev/beacon
export TELEGRAM_BOT_TOKEN=123456:ABC...   TELEGRAM_CHAT_ID=-1001234567890
export DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/<id>/<token>
python3 -m beacon run            # dashboard on http://127.0.0.1:8080
```

Open the dashboard, press **+ Add component**, enter name + current version.
The component is scanned immediately and then on every scheduled scan.
**Alerts → Send test alert** verifies both channels.

Alternatively keep the settings in a file: `python3 -m beacon --env-file ./beacon.env run`
(template: [`deploy/beacon.env.example`](deploy/beacon.env.example)).

## Configuration

Everything secret or deployment-specific comes from environment variables
(or the env file). Secrets are never stored in the database or sent to the browser.

| Variable | Default | Purpose |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | – | Bot token from [@BotFather](https://t.me/BotFather) |
| `TELEGRAM_CHAT_ID` | – | Chat/group/channel id (or `@channelname`); the bot must be a member |
| `TELEGRAM_THREAD_ID` | – | Optional forum-topic id |
| `DISCORD_WEBHOOK_URL` | – | Channel → *Integrations* → *Webhooks* → *Copy Webhook URL* |
| `BEACON_PORT` | `8080` | Dashboard/API port |
| `BEACON_HOST` | `127.0.0.1` | Bind address (`0.0.0.0` for all interfaces) |
| `BEACON_USER` / `BEACON_PASSWORD` | `soc` / – | Enables HTTP Basic auth when a password is set |
| `BEACON_DB` | `data/beacon.db` | SQLite file (created on first start) |
| `BEACON_PUBLIC_URL` | – | Dashboard link added to alerts |
| `NVD_API_KEY` | – | Optional; 50 instead of 5 requests / 30 s |
| `GITHUB_TOKEN` | – | Optional; lifts the 60 requests/hour anonymous limit |
| `BEACON_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Only for a self-hosted Bot API server / testing |
| `BEACON_NVD_DELAY` | `6.5` (`0.7` with `NVD_API_KEY`) | Seconds between two NVD requests; lower only if your key allows it |
| `BEACON_NOTIFY_PAUSE` | `1.1` | Minimum seconds between two outgoing Telegram/Discord messages |

A channel without credentials is simply skipped (shown as "not configured" on the *Alerts* tab).

How to find the Telegram chat id: add the bot to the SOC group, post a message,
then open `https://api.telegram.org/bot<token>/getUpdates` and read `message.chat.id`.

Operational settings live in the dashboard (**Settings** tab) and are stored in the database:

| Setting | Default | |
|---|---|---|
| CVE scan interval | 120 min | NVD asks automated clients to poll at most every 2 hours |
| "Recent" window | 30 days | New findings published inside the window trigger a CVE alert |
| Minimum severity to alert | LOW | Known-exploited CVEs alert regardless of severity |
| Alert on version-unverified matches | yes | Fresh CVEs that name the product before affected versions are published. When off, new unverified matches never alert, even if listed in KEV |
| Health interval / timeout | 60 s / 5 s | |
| Failures before alerting | 1 | Raise to 2–3 to ride out blips |
| Reminder while down | 60 min | 0 disables repeats |
| Verify TLS | yes | Disable only for self-signed internal endpoints |

## The stack

Each component has a **name** and **current version**, plus optional hints that make matching precise:

| Field | Used by | Example |
|---|---|---|
| NVD CPE `vendor:product` | NVD – exact version-range matching. The **Suggest** button looks it up in the NVD CPE dictionary. | `f5:nginx`, `postgresql:postgresql`, `o:linux:linux_kernel` |
| Package ecosystem (+ package name) | OSV.dev and GitHub advisories – for libraries/frameworks | `PyPI` / `django`, `Maven` / `org.apache.logging.log4j:log4j-core`, `npm` / `express` |
| Health check URL | Health monitoring. A bare base URL gets `/api/health` appended; a full URL is used as is. | `https://billing.internal:8443` |

With neither hint, Beacon falls back to an NVD keyword search and reports only
CVEs whose structured data names the product; without a version range these
are labelled **version unverified**.

When you edit a component's version it is re-scanned at once; findings that
no longer apply are marked *resolved* automatically.

CLI equivalents: `python3 -m beacon add nginx 1.24.0 --cpe f5:nginx --health-url https://edge.internal`,
`python3 -m beacon list`. Unlike the dashboard/API, `add` only stores the component: it is
scanned on the next scheduled scan, or run `python3 -m beacon scan` to scan right away.

## Sources

Seeded at cold start (first run with an empty database):

| Source | Type | What Beacon asks it |
|---|---|---|
| NVD (NIST) | `nvd` | CVEs whose CPE range contains your version (`virtualMatchString` + `versionStart/End`), plus recent CVEs naming the product |
| OSV.dev | `osv` | `POST /v1/query` with ecosystem, package, version |
| GitHub Advisory Database | `ghsa` | `GET /advisories?ecosystem=…&affects=package@version` |
| CISA KEV | `kev` | Catalog of known-exploited CVEs – flags matching findings and raises an alert when one of yours gets listed |

The **Sources** tab lets the SOC change any URL (mirror, proxy, on-prem cache),
disable or delete a source, add another of any type, or **Restore defaults**.
The extra type `feed` accepts any RSS/Atom advisory feed (vendor PSIRT,
distro announcements…): recent entries that mention a component by name become
*version unverified* findings.

Per-source status (ok / error + message, last check time) is shown on the tab.
The KEV default points at CISA's official GitHub mirror because `www.cisa.gov`
answers non-browser clients with HTTP 403.

> This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Alerts

| Alert | When |
|---|---|
| 🚨 *N new CVEs affecting X 1.2.3* | A scan finds CVEs it has not seen before for that component and they are recent (or known exploited). One digest per component per scan, most severe first. The first scan of a component sends a single *baseline* summary of older CVEs instead of nothing. |
| ⚠️ *CVE now known to be exploited* | A finding you already had appears in CISA KEV |
| 🔴 *Health check failed: X* | `GET <health url>` times out, cannot connect, returns non-2xx, or returns JSON whose `status` says `down`/`error`/`unhealthy`… |
| 🟢 *Recovered: X is healthy again* | First passing check after an alert |

Each alert is sent once and logged on the **Alerts** tab with per-channel delivery
status. Failed deliveries are retried (up to 5 attempts); HTTP 429 `retry_after`
from Telegram/Discord is honoured. Advisory text is escaped, and Discord
mentions are disabled (`allowed_mentions`), so scraped content cannot ping `@everyone`.

## Run as a service (systemd)

```bash
sudo useradd --system --home /opt/beacon --shell /usr/sbin/nologin beacon
sudo mkdir -p /opt/beacon /etc/beacon
sudo cp -r beacon README.md /opt/beacon/
sudo install -m 600 -o beacon -g beacon deploy/beacon.env.example /etc/beacon/beacon.env
sudoedit /etc/beacon/beacon.env                 # token, chat id, webhook, port
sudo cp deploy/beacon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now beacon
journalctl -u beacon -f
```

The unit runs as an unprivileged user with a read-only filesystem; the database
lives in `/var/lib/beacon` (created by systemd via `StateDirectory=`).

**Exposure.** By default the dashboard listens on loopback only. To reach it from
other machines either put it behind your reverse proxy / SSO, or set
`BEACON_HOST=0.0.0.0` together with `BEACON_PASSWORD` (Basic auth; use TLS in
front of it). Anyone who can reach the API can edit the stack and make the
daemon request arbitrary URLs (sources, health checks) – treat it as a SOC-internal tool.
`GET /api/health` stays unauthenticated so Beacon itself can be monitored.

One-shot commands (cron-friendly, same database): `python3 -m beacon scan`,
`python3 -m beacon health`, `python3 -m beacon test-notify`. Each runs once and exits.
The `run` daemon already schedules scans and health checks, so cron is only needed when
you run Beacon without the daemon, e.g.:

```cron
# /etc/cron.d/beacon
0 */2 * * *  beacon  cd /opt/beacon && python3 -m beacon --env-file /etc/beacon/beacon.env scan
*/5 * * * *  beacon  cd /opt/beacon && python3 -m beacon --env-file /etc/beacon/beacon.env health
```

## API

JSON over HTTP; writes require `Content-Type: application/json`.

```
GET    /api/state                      everything the dashboard shows
GET    /api/components                 POST /api/components
PUT    /api/components/{id}            DELETE /api/components/{id}
GET    /api/sources                    POST /api/sources
PUT    /api/sources/{id}               DELETE /api/sources/{id}
POST   /api/sources/restore-defaults
POST   /api/findings/{id}/status       {"status": "open" | "acknowledged" | "resolved"}
PUT    /api/settings
POST   /api/scan                       POST /api/health-check
POST   /api/notify/test
GET    /api/cpe-suggest?q=nginx
GET    /api/health
```

```bash
curl -X POST localhost:8080/api/components -H 'Content-Type: application/json' \
  -d '{"name":"nginx","version":"1.24.0","cpe":"f5:nginx","health_url":"https://edge.internal"}'
```

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

The suite needs no network: a local HTTP server plays NVD, OSV, GitHub, KEV,
an RSS feed, Telegram, Discord and the monitored services.

| File | Covers |
|---|---|
| `tests/test_versions.py` | version ordering, NVD / GitHub / OSV range matching, CPE parsing, CVSS scoring |
| `tests/test_sources.py` | cold-start default sources; NVD, OSV, GHSA, KEV and feed checks against mocked HTTP |
| `tests/test_notify.py` | Telegram and Discord payloads, limits, escaping, 429 retry, failure + retry, secret redaction |
| `tests/test_scanner.py` | scan → findings → one alert on both channels, dedup, KEV, upgrade resolution, source failures |
| `tests/test_health.py` | `/api/health` probing, failure → Telegram + Discord, threshold, reminder, recovery |
| `tests/test_web.py` | component / source CRUD API, dashboard state, settings, auth |

## Layout

```
beacon/__main__.py   CLI entry point            beacon/sources.py   NVD / OSV / GHSA / KEV / feed checkers
beacon/daemon.py     scheduler + lifecycle      beacon/scanner.py   scan orchestration, dedup, alert digests
beacon/web.py        JSON API + static page     beacon/health.py    health probes and alert state machine
beacon/db.py         SQLite schema + defaults   beacon/notify.py    Telegram + Discord rendering and delivery
beacon/versions.py   version / range matching   beacon/cvss.py      CVSS v3 base score
beacon/static/index.html   the dashboard        deploy/             systemd unit + env template
```

## Known limits

* Matching quality depends on the hints: without a CPE or ecosystem only keyword matching is possible.
* Version comparison is a tolerant generic ordering (semver / PEP 440 / letter suffixes), not a per-ecosystem implementation; unusual schemes can mis-order.
* NVD's CPE data lags publication by days; until then a CVE shows up as *version unverified* (if it names the product) or via OSV/GitHub.
* OSV records that only carry a CVSS v4 vector get their severity label from the advisory database, without a numeric score.
* Without an NVD API key each component costs two NVD requests spaced 6.5 s apart, so a 100-component stack takes about 20 minutes per scan.
