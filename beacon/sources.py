"""Vulnerability source checkers.

Every source type turns "component + version" into a list of normalised
vulnerability dicts:

    {vuln_id, aliases, title, description, severity, score, url, published,
     confidence}   # confidence: "confirmed" (version matched) | "possible"

Source *URLs* are data (the ``sources`` table), so the SOC can repoint them
(mirror, proxy, on-prem cache) or add more; the *type* selects the parser.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import requests

from . import __version__, cvss, versions

log = logging.getLogger("beacon.sources")

USER_AGENT = f"beacon-watchtower/{__version__}"
MAX_BODY = 32 * 1024 * 1024
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SUBJECT_WINDOW = 100   # chars of a CVE description in which its subject is normally named

# OSV ecosystem name -> GitHub advisory "ecosystem" parameter
GHSA_ECOSYSTEMS = {
    "pypi": "pip", "pip": "pip", "npm": "npm", "maven": "maven", "go": "go",
    "crates.io": "rust", "rust": "rust", "nuget": "nuget", "packagist": "composer",
    "composer": "composer", "rubygems": "rubygems", "hex": "erlang", "erlang": "erlang",
    "pub": "pub", "github actions": "actions", "actions": "actions",
    "swifturl": "swift", "swift": "swift",
}


class SourceError(Exception):
    pass


class Skip(Exception):
    """The source cannot be applied to this component (not an error)."""


@dataclass
class Result:
    vulns: list = field(default_factory=list)
    # True when the source returned *everything* affecting this exact version,
    # which lets the scanner auto-resolve findings that disappeared.
    complete: bool = False


class Http:
    """Small requests wrapper: timeouts, size cap, per-host throttling."""

    def __init__(self, session=None, timeout: float = 30, sleep=time.sleep):
        self.session = session or requests.Session()
        self.timeout = timeout
        self.sleep = sleep
        self._last: dict[str, float] = {}

    def throttle(self, key: str, delay: float) -> None:
        if delay <= 0:
            return
        wait = self._last.get(key, 0) + delay - time.monotonic()
        if wait > 0:
            self.sleep(wait)
        self._last[key] = time.monotonic()

    def request(self, method: str, url: str, **kw) -> requests.Response:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
        headers.update(kw.pop("headers", None) or {})
        try:
            resp = self.session.request(method, url, headers=headers, timeout=self.timeout, **kw)
        except requests.RequestException as exc:
            raise SourceError(f"{type(exc).__name__}: {exc}") from None
        if len(resp.content) > MAX_BODY:
            raise SourceError("response too large")
        if resp.status_code >= 400:
            detail = resp.headers.get("message") or resp.text[:200]
            raise SourceError(f"HTTP {resp.status_code}: {detail}".strip())
        return resp

    def json(self, method: str, url: str, **kw):
        resp = self.request(method, url, **kw)
        try:
            return resp.json(), resp
        except ValueError:
            raise SourceError("response is not valid JSON") from None


@dataclass
class Context:
    http: Http
    cfg: object                       # beacon.config.Config
    recent_days: int = 30
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    cache: dict = field(default_factory=dict)


def parse_date(value) -> datetime | None:
    if not value:
        return None
    s = str(value).strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = parsedate_to_datetime(s)
        except (TypeError, ValueError):
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(value) -> str | None:
    dt = parse_date(value)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def _first_line(text: str, limit: int = 140) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _word_in(name: str, text: str) -> bool:
    name = (name or "").strip()
    if len(name) < 2:
        return False
    return re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", text or "", re.I) is not None


# ====================================================================== NVD

def nvd_severity(cve: dict) -> tuple[str, float | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        for m in entries:
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            label = data.get("baseSeverity") or m.get("baseSeverity")  # v2 keeps it outside cvssData
            if score is not None or label:
                sev = cvss.normalize_severity(label)
                if sev == "UNKNOWN":
                    sev = cvss.severity_for(score)
                return sev, score
    return "UNKNOWN", None


def nvd_to_vuln(cve: dict, confidence: str) -> dict:
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cid = cve.get("id", "")
    sev, score = nvd_severity(cve)
    return {"vuln_id": cid, "aliases": [], "title": _first_line(desc), "description": desc,
            "severity": sev, "score": score, "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "published": iso(cve.get("published")), "confidence": confidence,
            "kev": bool(cve.get("cisaExploitAdd")), "kev_added": cve.get("cisaExploitAdd")}


def nvd_match(cve: dict, comp: dict) -> str | None:
    """Local applicability check used for keyword results.

    "confirmed": a CPE range / affected entry for this product covers the version
    "possible":  the CVE is not analysed yet (no version data) but names the product
    None:        about another product, or the version is outside every range
    """
    cpe = versions.parse_cpe(comp.get("cpe", ""))
    products = {versions.norm_product(comp["name"])}
    vendor = None
    if cpe:
        products.add(cpe["product"])
        vendor = cpe["vendor"]
    seen = False
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                res = versions.cpe_match_applies(match, comp["version"], products, vendor)
                if res is None:
                    continue
                seen = True
                if res:
                    return "confirmed"
    if seen:
        return None
    named, has_affected = False, False
    for aff in cve.get("affected") or []:
        for data in aff.get("affectedData") or []:
            has_affected = True
            product = data.get("product", "")
            if versions.norm_product(product) not in products and not _word_in(comp["name"], product):
                continue
            named = True
            listed = [v for v in data.get("versions") or [] if re.match(r"^v?\d[\w.\-+]*$", str(v.get("version", "")))]
            if any(v.get("status") == "affected" and versions.compare(comp["version"], v["version"]) == 0
                   for v in listed):
                return "confirmed"
    if cve.get("vulnStatus") in ("Rejected", "REJECT"):
        return None
    if cve.get("configurations"):
        return None  # analysed, and our product is not in the applicability statement
    if has_affected:
        # the CNA says which product is affected: only keep it if that is ours
        # (a WordPress plugin CVE that merely mentions "nginx" is not an nginx CVE)
        return "possible" if named else None
    # no structured data at all yet: require the product to be the subject,
    # i.e. named at the very start of the description
    desc = " ".join(d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en")
    return "possible" if _word_in(comp["name"], desc[:SUBJECT_WINDOW]) else None


def _nvd_pages(src: dict, params: dict, ctx: Context, max_pages: int = 5):
    headers = {"apiKey": ctx.cfg.nvd_api_key} if ctx.cfg.nvd_api_key else {}
    start, pages = 0, 0
    while True:
        ctx.http.throttle("nvd", ctx.cfg.effective_nvd_delay)
        data, _ = ctx.http.json("GET", src["url"], params={**params, "startIndex": start}, headers=headers)
        items = data.get("vulnerabilities") or []
        for item in items:
            if item.get("cve"):
                yield item["cve"]
        start += len(items)
        pages += 1
        if not items or start >= int(data.get("totalResults", 0)) or pages >= max_pages:
            return


def check_nvd(src: dict, comp: dict, ctx: Context) -> Result:
    out: dict[str, dict] = {}
    cpe = versions.parse_cpe(comp.get("cpe", ""))
    complete = False
    if cpe:
        # server-side: every CVE whose CPE applicability range contains our version
        ver = comp["version"].strip()
        params = {"virtualMatchString": f"cpe:2.3:{cpe['part']}:{cpe['vendor']}:{cpe['product']}",
                  "versionStart": ver, "versionStartType": "including",
                  "versionEnd": ver, "versionEndType": "including", "noRejected": ""}
        for cve in _nvd_pages(src, params, ctx):
            out[cve["id"]] = nvd_to_vuln(cve, "confirmed")
        complete = True
    # recent CVEs naming the product: catches records NVD has not analysed yet
    # (no CPE configuration) and components without a CPE mapping
    days = max(1, min(int(ctx.recent_days), 119))
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    keyword = comp["name"] if not cpe else cpe["product"].replace("_", " ")
    params = {"keywordSearch": keyword, "pubStartDate": (ctx.now - timedelta(days=days)).strftime(fmt),
              "pubEndDate": ctx.now.strftime(fmt), "noRejected": ""}
    for cve in _nvd_pages(src, params, ctx, max_pages=2):
        if cve.get("id") in out:
            continue
        verdict = nvd_match(cve, comp)
        if verdict:
            out[cve["id"]] = nvd_to_vuln(cve, verdict)
    return Result(list(out.values()), complete)


# ====================================================================== OSV

def osv_severity(v: dict) -> tuple[str, float | None]:
    score = None
    for s in v.get("severity") or []:
        if s.get("type") == "CVSS_V3":
            score = cvss.base_score_v3(s.get("score", ""))
            if score is not None:
                break
    label = cvss.normalize_severity((v.get("database_specific") or {}).get("severity"))
    if score is not None:
        return cvss.severity_for(score), score
    return label, None


def osv_to_vuln(v: dict) -> dict:
    aliases = [a for a in v.get("aliases") or [] if isinstance(a, str)]
    cve = next((a.upper() for a in aliases if CVE_RE.fullmatch(a)), None)
    vid = cve or v.get("id", "")
    sev, score = osv_severity(v)
    names = sorted({x for x in [v.get("id", "")] + aliases if x and x != vid})
    return {"vuln_id": vid, "aliases": names,
            "title": v.get("summary") or _first_line(v.get("details", "")),
            "description": v.get("details") or v.get("summary") or "",
            "severity": sev, "score": score, "url": f"https://osv.dev/vulnerability/{v.get('id', '')}",
            "published": iso(v.get("published")), "confidence": "confirmed"}


def check_osv(src: dict, comp: dict, ctx: Context) -> Result:
    if not comp.get("ecosystem"):
        raise Skip("no package ecosystem set")
    body = {"package": {"name": comp.get("package") or comp["name"], "ecosystem": comp["ecosystem"]},
            "version": comp["version"]}
    vulns, pages = [], 0
    while True:
        data, _ = ctx.http.json("POST", src["url"], json=body)
        for v in data.get("vulns") or []:
            if not v.get("withdrawn"):
                vulns.append(osv_to_vuln(v))
        token = data.get("next_page_token")
        pages += 1
        if not token or pages >= 10:
            break
        body = {**body, "page_token": token}
    return Result(vulns, complete=True)


# ===================================================================== GHSA

def ghsa_to_vuln(a: dict) -> dict:
    vid = a.get("cve_id") or a.get("ghsa_id", "")
    sevs = a.get("cvss_severities") or {}
    score = None
    for key in ("cvss_v3", "cvss_v4"):
        s = (sevs.get(key) or {}).get("score")
        if s:
            score = float(s)
            break
    if score is None and (a.get("cvss") or {}).get("score"):
        score = float(a["cvss"]["score"])
    sev = cvss.normalize_severity(a.get("severity"))
    if sev == "UNKNOWN":
        sev = cvss.severity_for(score)
    aliases = sorted({x for x in [a.get("ghsa_id")] if x and x != vid})
    return {"vuln_id": vid, "aliases": aliases, "title": a.get("summary") or "",
            "description": a.get("description") or a.get("summary") or "",
            "severity": sev, "score": score,
            "url": a.get("html_url") or f"https://github.com/advisories/{a.get('ghsa_id', '')}",
            "published": iso(a.get("published_at")), "confidence": "confirmed"}


def ghsa_applies(advisory: dict, package: str, version: str) -> bool:
    """Double-check the advisory's vulnerable_version_range locally."""
    verdicts = []
    for v in advisory.get("vulnerabilities") or []:
        name = ((v.get("package") or {}).get("name") or "").lower()
        if name != package.lower():
            continue
        verdicts.append(versions.satisfies(version, v.get("vulnerable_version_range") or ""))
    if not verdicts or any(v is None for v in verdicts):
        return True  # nothing we can evaluate: trust the server-side filter
    return any(verdicts)


def check_ghsa(src: dict, comp: dict, ctx: Context) -> Result:
    eco = GHSA_ECOSYSTEMS.get((comp.get("ecosystem") or "").lower())
    if not eco:
        raise Skip("ecosystem not covered by GitHub advisories" if comp.get("ecosystem")
                   else "no package ecosystem set")
    package = comp.get("package") or comp["name"]
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if ctx.cfg.github_token:
        headers["Authorization"] = f"Bearer {ctx.cfg.github_token}"
    url, params = src["url"], {"ecosystem": eco, "affects": f"{package}@{comp['version']}", "per_page": 100}
    vulns, pages = [], 0
    while url and pages < 5:
        data, resp = ctx.http.json("GET", url, params=params, headers=headers)
        if not isinstance(data, list):
            raise SourceError("unexpected response shape")
        for a in data:
            if not a.get("withdrawn_at") and ghsa_applies(a, package, comp["version"]):
                vulns.append(ghsa_to_vuln(a))
        url, params = (resp.links.get("next") or {}).get("url"), None
        pages += 1
    return Result(vulns, complete=True)


# ====================================================================== KEV

def fetch_kev(src: dict, ctx: Context) -> dict[str, dict]:
    """Return {CVE id: record} from a CISA KEV-format JSON catalog."""
    data, _ = ctx.http.json("GET", src["url"])
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise SourceError("not a KEV catalog (missing 'vulnerabilities')")
    return {str(i.get("cveID", "")).upper(): i for i in items if i.get("cveID")}


# ===================================================================== feed

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def parse_feed(text: str) -> list[dict]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise SourceError(f"not a valid RSS/Atom feed: {exc}") from None
    items = []
    for el in root.iter():
        if _local(el.tag) not in ("item", "entry"):
            continue
        item = {"title": "", "text": "", "link": "", "date": None}
        for child in el:
            tag, val = _local(child.tag), "".join(child.itertext()).strip()
            if tag == "title":
                item["title"] = val
            elif tag in ("description", "summary", "content", "encoded"):
                item["text"] += " " + re.sub(r"<[^>]+>", " ", val)
            elif tag == "link":
                item["link"] = item["link"] or child.get("href") or val
            elif tag in ("pubdate", "updated", "published", "date"):
                item["date"] = item["date"] or val
        items.append(item)
    return items


def check_feed(src: dict, comp: dict, ctx: Context) -> Result:
    key = ("feed", src["url"])
    if key not in ctx.cache:  # fetch once per scan, match against every component
        ctx.cache[key] = parse_feed(ctx.http.request("GET", src["url"]).text)
    cutoff = ctx.now - timedelta(days=ctx.recent_days)
    vulns = []
    for item in ctx.cache[key]:
        blob = f"{item['title']} {item['text']}"
        if not _word_in(comp["name"], blob):
            continue
        when = parse_date(item["date"])
        if when and when < cutoff:
            continue
        m = CVE_RE.search(blob)
        link = item["link"] if item["link"].startswith(("http://", "https://")) else ""
        vid = m.group(0).upper() if m else "ADV-" + hashlib.sha1(
            (item["link"] or item["title"]).encode()).hexdigest()[:10].upper()
        vulns.append({"vuln_id": vid, "aliases": [], "title": _first_line(item["title"]),
                      "description": " ".join(item["text"].split())[:2000], "severity": "UNKNOWN",
                      "score": None, "url": link, "published": iso(item["date"]), "confidence": "possible"})
    return Result(vulns, complete=False)


CHECKERS = {"nvd": check_nvd, "osv": check_osv, "ghsa": check_ghsa, "feed": check_feed}


def suggest_cpe(query: str, ctx: Context, url: str = "https://services.nvd.nist.gov/rest/json/cpes/2.0") -> list[dict]:
    """Look up candidate vendor:product pairs in the NVD CPE dictionary."""
    headers = {"apiKey": ctx.cfg.nvd_api_key} if ctx.cfg.nvd_api_key else {}
    ctx.http.throttle("nvd", ctx.cfg.effective_nvd_delay)
    data, _ = ctx.http.json("GET", url, params={"keywordSearch": query, "resultsPerPage": 200}, headers=headers)
    seen: dict[str, dict] = {}
    for p in data.get("products") or []:
        cpe = p.get("cpe") or {}
        parsed = versions.parse_cpe(cpe.get("cpeName", ""))
        if not parsed or cpe.get("deprecated"):
            continue
        key = f"{parsed['part']}:{parsed['vendor']}:{parsed['product']}"
        title = next((t.get("title", "") for t in cpe.get("titles") or [] if t.get("lang") == "en"), "")
        entry = seen.setdefault(key, {"cpe": f"cpe:2.3:{key}", "example": title, "count": 0})
        entry["count"] += 1
    return sorted(seen.values(), key=lambda e: -e["count"])[:15]
