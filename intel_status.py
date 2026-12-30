"""Cached monthly CISA KEV, NVD critical CVEs, and public RSS headlines."""

from __future__ import annotations

import html
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from vendor_advisories import BASE_PRODUCTS, PRODUCT_ALIASES, SOURCE_DEFINITIONS, collect_advisories


MYT = ZoneInfo("Asia/Kuala_Lumpur")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NEWS_FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
}
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)
CRITICAL_REPORT = re.compile(r"\bcritical\b.{0,90}\b(vulnerabilit\w*|flaws?|bugs?|CVE-\d)", re.I)
KEV_REPORT = re.compile(r"\bKEV\b|known.exploited|\bCISA\b.{0,90}\b(catalog|exploited)\b", re.I)
PRODUCT_SCHEMA = 1


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def months_for(now: datetime) -> list[str]:
    current = now.astimezone(MYT)
    absolute = current.year * 12 + current.month - 1
    return [f"{(absolute - offset) // 12:04d}-{(absolute - offset) % 12 + 1:02d}" for offset in range(12)]


def month_bounds(month: str, now: datetime) -> tuple[datetime, datetime]:
    year, number = map(int, month.split("-"))
    start = datetime(year, number, 1, tzinfo=MYT)
    end = datetime(year + (number == 12), number % 12 + 1, 1, tzinfo=MYT) - timedelta(milliseconds=1)
    return start.astimezone(timezone.utc), min(end.astimezone(timezone.utc), now)


def fetch_bytes(url: str, timeout: int = 15) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "SECOPS-Portal/1.0 (monthly intelligence)",
                                                  "Accept": "application/json, application/rss+xml, application/xml"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read(16 * 1024 * 1024 + 1)
    if len(body) > 16 * 1024 * 1024:
        raise ValueError("Source response is too large")
    return body


def plain_text(value: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", value)).split())


def safe_link(value: str) -> bool:
    parsed = urllib.parse.urlsplit(value)
    return parsed.scheme in {"https", "http"} and bool(parsed.netloc) and not (parsed.username or parsed.password)


def product_label(vendor: str, product: str) -> str:
    if not isinstance(product, str):
        return ""
    if not isinstance(vendor, str):
        vendor = ""
    product = " ".join(product.replace("_", " ").split())
    vendor = " ".join(vendor.replace("_", " ").split())
    if product.casefold() in {"", "*", "-", "n/a", "unknown"}:
        return ""
    return f"{vendor} · {product}" if vendor.casefold() not in {"", "*", "-", "n/a", "unknown"} else product


def distinct_products(labels) -> list[str]:
    products = {}
    for label in labels:
        if label:
            products.setdefault(label.casefold(), label)
    return sorted(products.values(), key=str.casefold)


def affected_products(cve: dict) -> list[str]:
    """Read explicit affected products, including legacy vulnerable CPE nodes."""
    labels = []
    for authority in cve.get("affected", []):
        for affected in authority.get("affectedData", []):
            labels.append(product_label(affected.get("vendor", ""), affected.get("product", "")))

    def visit(node) -> None:
        if isinstance(node, list):
            for child in node:
                visit(child)
        elif isinstance(node, dict):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable") is not True:
                    continue
                # Split the formatted CPE binding while preserving escaped colons.
                fields, field, escaped = [], [], False
                for character in match.get("criteria", ""):
                    if escaped:
                        field.append(character)
                        escaped = False
                    elif character == "\\":
                        escaped = True
                    elif character == ":":
                        fields.append("".join(field))
                        field = []
                    else:
                        field.append(character)
                fields.append("".join(field))
                if len(fields) >= 5 and fields[:2] == ["cpe", "2.3"]:
                    labels.append(product_label(fields[3], fields[4]))
            visit(node.get("nodes", []))
            visit(node.get("children", []))

    visit(cve.get("configurations", []))
    return distinct_products(labels)


def normalize_critical(cve: dict) -> dict | None:
    identifier = cve.get("id", "").upper()
    if not CVE_PATTERN.fullmatch(identifier) or cve.get("vulnStatus") == "Rejected":
        return None
    scores = []
    for group in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for metric in cve.get("metrics", {}).get(group, []):
            score = metric.get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)) and 9 <= score <= 10:
                scores.append((float(score), metric.get("cvssData", {}).get("version", ""), metric.get("source", "")))
    if not scores:
        return None
    score, version, source = max(scores)
    description = next((item.get("value", "") for item in cve.get("descriptions", []) if item.get("lang") == "en"), "")
    published = parse_time(cve["published"]).astimezone(timezone.utc).isoformat()
    return dict(cve=identifier, score=score, scoreVersion=version, scoreSource=source,
                published=published, description=plain_text(description)[:420], products=affected_products(cve),
                url=f"https://nvd.nist.gov/vuln/detail/{identifier}")


def parse_feed(body: bytes, source: str) -> list[dict]:
    if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
        raise ValueError("Unsupported feed declaration")
    root = ET.fromstring(body)
    items = root.findall("./channel/item")
    if not items and root.tag != "rss":
        raise ValueError("Expected an RSS feed")
    stories = []
    for item in items:
        title, link, published = item.findtext("title", ""), item.findtext("link", ""), item.findtext("pubDate", "")
        if not title or not published or not safe_link(link):
            continue
        try:
            date = parsedate_to_datetime(published)
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        description = item.findtext("description", "")
        for child in item:
            if child.tag.endswith("}encoded"):
                description += " " + (child.text or "")
        text = plain_text(title + " " + description)
        stories.append(dict(title=plain_text(title)[:300], url=link, source=source,
                            published=date.astimezone(timezone.utc).isoformat(),
                            cves=sorted(set(match.upper() for match in CVE_PATTERN.findall(text)))[:30],
                            reportedCritical=bool(CRITICAL_REPORT.search(text)), reportedKEV=bool(KEV_REPORT.search(text))))
    return stories


class IntelStatus:
    """Return immediately while bounded daemon workers refresh public sources."""

    def __init__(self, project_root: Path):
        self.cache_root = project_root / ".intel-cache"
        self.lock = threading.RLock()
        self.records: dict[str, dict] = {}
        self.jobs: set[str] = set()
        self.attempts: dict[str, float] = {}
        self.nvd_lock = threading.Lock()
        self.last_nvd_request = 0.0
        self.stop_event = threading.Event()
        self.monitor: threading.Thread | None = None
        from intel_trends import YearlyTrends
        self.trends = YearlyTrends(self)
        from threat_intel import ThreatIntel
        self.threat = ThreatIntel(self)

    def start(self) -> None:
        with self.lock:
            if self.monitor is None:
                self.monitor = threading.Thread(target=self._monitor, name="intel-refresh", daemon=True)
                self.monitor.start()

    def _monitor(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.snapshot()
                self.trends.tick()
                self.threat.tick()
            except Exception:
                logging.exception("Monthly intelligence refresh failed")
            self.stop_event.wait(300)

    def stop(self) -> None:
        self.stop_event.set()
        if self.monitor is not None:
            self.monitor.join(timeout=1)
        self.trends.stop()

    def cached(self, key: str) -> dict:
        with self.lock:
            if key not in self.records:
                record = {}
                path = self.cache_root / f"{key}.json"
                try:
                    if not path.is_symlink() and path.stat().st_size <= 16 * 1024 * 1024:
                        candidate = json.loads(path.read_text())
                        stamp = parse_time(candidate["fetchedAt"])
                        if isinstance(candidate.get("data"), dict) and stamp <= datetime.now(timezone.utc) + timedelta(minutes=5):
                            record = candidate
                except (OSError, ValueError, KeyError, TypeError):
                    pass
                self.records[key] = record
            return dict(self.records[key])

    def schedule(self, key: str, loader, ttl: int, force: bool) -> dict:
        record = self.cached(key)
        with self.lock:
            needs_products = key.startswith("nvd-") and record.get("data", {}).get("productSchema") != PRODUCT_SCHEMA
            if record.get("warnings"):
                ttl = min(ttl, 300)
            age = (datetime.now(timezone.utc) - parse_time(record["fetchedAt"])).total_seconds() if record.get("fetchedAt") else float("inf")
            since_attempt = time.monotonic() - self.attempts.get(key, float("-inf"))
            retry_wait = 300 if record.get("error") or record.get("warnings") else 60
            nvd_busy = key.startswith("nvd-") and any(job.startswith("nvd-") for job in self.jobs)
            advisory_busy = key.startswith("advisories-") and any(job.startswith("advisories-") for job in self.jobs)
            refresh_needed = age >= ttl or force or needs_products
            if key not in self.jobs and not nvd_busy and not advisory_busy and len(self.jobs) < 4 and since_attempt >= retry_wait and refresh_needed:
                self.jobs.add(key)
                self.attempts[key] = time.monotonic()
                threading.Thread(target=self.refresh, args=(key, loader), name=f"intel-{key}", daemon=True).start()
            record["updating"] = key in self.jobs or (refresh_needed and (nvd_busy or advisory_busy or len(self.jobs) >= 4))
            if needs_products and record.get("data"):
                record["warnings"] = [*record.get("warnings", []), "Product metadata is updating."]
        record["stale"] = age >= ttl or bool(record.get("error"))
        return record

    def refresh(self, key: str, loader) -> None:
        try:
            data, source, warnings = loader()
            record = dict(data=data, source=source, warnings=warnings, fetchedAt=datetime.now(timezone.utc).isoformat())
            try:
                self.cache_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                temporary = self.cache_root / f".{key}.{os.getpid()}.tmp"
                temporary.write_text(json.dumps(record, separators=(",", ":")))
                temporary.replace(self.cache_root / f"{key}.json")
            except OSError:
                record["warnings"] = [*warnings, "Disk cache unavailable; readings are held in memory."]
            with self.lock:
                self.records[key] = record
        except Exception as error:
            message = f"Source returned HTTP {error.code}." if isinstance(error, urllib.error.HTTPError) else "Source refresh failed; retrying later."
            with self.lock:
                self.records[key] = {**self.cached(key), "error": message}
        finally:
            with self.lock:
                self.jobs.discard(key)

    def load_kev(self) -> tuple[dict, str, list]:
        for source in (KEV_URL, KEV_MIRROR):
            try:
                catalog = json.loads(fetch_bytes(source))
                entries = catalog["vulnerabilities"]
                if not isinstance(entries, list) or not entries or catalog["count"] != len(entries):
                    raise ValueError("Invalid KEV catalog")
                seen = set()
                for entry in entries:
                    if not CVE_PATTERN.fullmatch(entry["cveID"]) or entry["cveID"] in seen:
                        raise ValueError("Invalid KEV identifier")
                    seen.add(entry["cveID"])
                    datetime.strptime(entry["dateAdded"], "%Y-%m-%d")
                return dict(entries=entries, released=catalog["dateReleased"], version=catalog["catalogVersion"]), source, []
            except (OSError, ValueError, KeyError, TypeError):
                continue
        raise ValueError("Both official KEV sources are unavailable")

    def nvd_request(self, parameters: dict, timeout: int = 15) -> dict:
        with self.nvd_lock:
            # The unauthenticated NVD limit is five requests per thirty seconds.
            delay = 6.5 - (time.monotonic() - self.last_nvd_request)
            if delay > 0:
                time.sleep(delay)
            self.last_nvd_request = time.monotonic()
            url = NVD_URL + "?" + urllib.parse.urlencode(parameters)
            return json.loads(fetch_bytes(url) if timeout == 15 else fetch_bytes(url, timeout=timeout))

    def load_nvd(self, month: str) -> tuple[dict, str, list]:
        now = datetime.now(timezone.utc)
        start, end = month_bounds(month, now)
        bounds = dict(pubStartDate=start.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                      pubEndDate=end.isoformat(timespec="milliseconds").replace("+00:00", "Z"), resultsPerPage=2000)
        found, warnings, completed = {}, [], 0
        for severity in ("cvssV3Severity", "cvssV4Severity"):
            try:
                index = 0
                for page in range(3):
                    payload = self.nvd_request({**bounds, severity: "CRITICAL", "startIndex": index})
                    records = payload["vulnerabilities"]
                    total = payload["totalResults"]
                    if not isinstance(records, list) or not isinstance(total, int):
                        raise ValueError("Invalid NVD response")
                    for record in records:
                        normalized = normalize_critical(record["cve"])
                        if normalized and start <= parse_time(normalized["published"]) <= end:
                            previous = found.get(normalized["cve"])
                            if previous is None or normalized["score"] > previous["score"]:
                                found[normalized["cve"]] = normalized
                    index += len(records)
                    if index >= total:
                        completed += 1
                        break
                    if not records:
                        raise ValueError("Incomplete NVD page")
                else:
                    warnings.append("NVD page limit reached; the critical list is incomplete.")
            except (OSError, ValueError, KeyError, TypeError):
                warnings.append(f"NVD {'CVSS v3' if severity == 'cvssV3Severity' else 'CVSS v4'} results are incomplete.")
        if not completed and not found:
            raise ValueError("NVD queries unavailable")
        return dict(entries=list(found.values()), complete=completed == 2, productSchema=PRODUCT_SCHEMA), NVD_URL, warnings

    def load_news(self) -> tuple[dict, str, list]:
        previous = self.cached("news").get("data", {})
        stories = {item["url"]: item for item in previous.get("stories", [])}
        feeds = dict(previous.get("feeds", {}))
        warnings, successes = [], 0
        now = datetime.now(timezone.utc)
        for name, url in NEWS_FEEDS.items():
            try:
                incoming = parse_feed(fetch_bytes(url), name)
                for story in incoming:
                    if now - timedelta(days=400) <= parse_time(story["published"]) <= now + timedelta(minutes=5):
                        stories[story["url"]] = story
                feeds[name] = dict(url=url, fetchedAt=now.isoformat())
                successes += 1
            except (OSError, ValueError, ET.ParseError):
                feeds[name] = {**feeds.get(name, {}), "url": url, "error": "Feed refresh failed."}
                warnings.append(f"{name} is unavailable; earlier saved headlines are retained.")
        if not successes:
            raise ValueError("News feeds unavailable")
        retained = sorted((story for story in stories.values() if parse_time(story["published"]) >= now - timedelta(days=400)),
                          key=lambda story: story["published"], reverse=True)[:5000]
        return dict(stories=retained, feeds=feeds), "Public publisher RSS feeds", warnings

    def load_advisories(self, month: str) -> tuple[dict, str, list]:
        previous = self.cached(f"advisories-{month}").get("data", {})
        return collect_advisories(month, previous, fetch_bytes, datetime.now(timezone.utc))

    @staticmethod
    def source_state(record: dict, name: str, url: str) -> dict:
        state = "loading" if not record.get("data") and record.get("updating") else "unavailable" if not record.get("data") else "stale" if record.get("stale") else "partial" if record.get("warnings") else "ready"
        return dict(name=name, url=record.get("source", url), state=state, fetchedAt=record.get("fetchedAt"),
                    updating=record.get("updating", False), messages=[*record.get("warnings", []), *([record["error"]] if record.get("error") else [])])

    def snapshot(self, month: str | None = None, force: bool = False) -> dict:
        now = datetime.now(timezone.utc)
        months = months_for(now)
        month = month or months[0]
        if month not in months:
            raise ValueError("Choose a month within the last twelve months.")
        kev = self.schedule("kev", self.load_kev, 3600, force)
        nvd = self.schedule(f"nvd-{month}", lambda: self.load_nvd(month), 21600, force)
        news = self.schedule("news", self.load_news, 1800, force)
        advisories = self.schedule(f"advisories-{month}", lambda: self.load_advisories(month), 1800, force)
        kev_data, nvd_data, news_data = kev.get("data", {}), nvd.get("data", {}), news.get("data", {})
        advisory_data = advisories.get("data", {})
        catalog = {entry["cveID"]: entry for entry in kev_data.get("entries", [])}
        critical = {entry["cve"]: {**entry, "products": entry.get("products", []),
                                   "kev": entry["cve"] in catalog if kev_data else None}
                    for entry in nvd_data.get("entries", [])}
        products_by_cve = {
            identifier: distinct_products([product_label(entry.get("vendorProject", ""), entry.get("product", "")),
                                           *critical.get(identifier, {}).get("products", [])])
            for identifier, entry in catalog.items()
        }
        for identifier, entry in critical.items():
            products_by_cve.setdefault(identifier, entry["products"])
            entry["products"] = products_by_cve[identifier]
        additions = []
        for entry in catalog.values():
            if entry["dateAdded"].startswith(month):
                additions.append(dict(cve=entry["cveID"], vendor=entry.get("vendorProject", ""), product=entry.get("product", ""),
                                      products=products_by_cve[entry["cveID"]],
                                      title=entry.get("vulnerabilityName", ""), added=entry["dateAdded"],
                                      due=entry.get("dueDate", ""), ransomware=entry.get("knownRansomwareCampaignUse", "Unknown"),
                                      action=entry.get("requiredAction", ""), url=f"https://nvd.nist.gov/vuln/detail/{entry['cveID']}"))
        coverage = []
        for story in news_data.get("stories", []):
            if parse_time(story["published"]).astimezone(MYT).strftime("%Y-%m") != month:
                continue
            kev_matches = [cve for cve in story["cves"] if cve in catalog]
            critical_matches = [cve for cve in story["cves"] if cve in critical]
            if kev_matches or critical_matches or story.get("reportedKEV") or story.get("reportedCritical"):
                coverage.append({**story, "kevMatches": kev_matches, "criticalMatches": critical_matches,
                                 "products": distinct_products(label for cve in story["cves"] for label in products_by_cve.get(cve, []))})
        additions.sort(key=lambda entry: (entry["added"], entry["cve"]), reverse=True)
        critical_entries = sorted(critical.values(), key=lambda entry: (entry["published"], entry["score"]), reverse=True)
        advisory_entries = [{**entry, "kevMatches": [cve for cve in entry["cves"] if cve in catalog],
                             "criticalMatches": [cve for cve in entry["cves"] if cve in critical]}
                            for entry in advisory_data.get("entries", [])]
        sources = [{**self.source_state(kev, "CISA KEV", KEV_URL), "kind": "kev"},
                   {**self.source_state(nvd, "NVD critical CVEs", NVD_URL), "kind": "critical"}]
        for name, url in NEWS_FEEDS.items():
            feed = news_data.get("feeds", {}).get(name, {})
            sources.append(dict(name=name, url=url, kind="news", fetchedAt=feed.get("fetchedAt"), updating=news.get("updating", False),
                                state="stale" if feed.get("fetchedAt") and (feed.get("error") or news.get("stale")) else "ready" if feed.get("fetchedAt") else "loading" if news.get("updating") else "unavailable",
                                messages=[feed["error"]] if feed.get("error") else []))
        for key, (name, url) in SOURCE_DEFINITIONS.items():
            feed = advisory_data.get("feeds", {}).get(key, {})
            state = "stale" if feed.get("fetchedAt") and (feed.get("error") or advisories.get("stale")) else "ready" if feed.get("fetchedAt") else "loading" if advisories.get("updating") else "unavailable"
            if state == "ready" and any("incomplete" in message for message in feed.get("messages", [])):
                state = "partial"
            sources.append(dict(name=name, url=url, kind="advisories", state=state, fetchedAt=feed.get("fetchedAt"),
                                updating=advisories.get("updating", False),
                                messages=[*feed.get("messages", []), *([feed["error"]] if feed.get("error") else [])]))
        known_products = [product_label(entry.get("vendorProject", ""), entry.get("product", "")) for entry in catalog.values()]
        known_vendors = [entry.get("vendorProject", "") for entry in catalog.values()]
        options = distinct_products([*known_products, *known_vendors, *PRODUCT_ALIASES,
                                     *(product for values in BASE_PRODUCTS.values() for product in values),
                                     *(label for entry in [*additions, *critical_entries, *coverage, *advisory_entries] for label in entry["products"])])
        return dict(month=month, currentMonth=months[0], months=months, checkedAt=now.isoformat(),
                    updating=any(record.get("updating") for record in (kev, nvd, news, advisories)),
                    counts=dict(kev=len(additions) if kev_data else None, critical=len(critical_entries) if nvd_data else None,
                                news=len(coverage) if news_data else None, advisories=len(advisory_entries) if advisory_data else None),
                    kev=additions, critical=critical_entries, news=coverage, advisories=advisory_entries, sources=sources,
                    productOptions=options, productAliases=PRODUCT_ALIASES,
                    productMetadataPending=bool(nvd_data) and nvd_data.get("productSchema") != PRODUCT_SCHEMA,
                    nvdComplete=nvd_data.get("complete", False), catalogReleased=kev_data.get("released"),
                    notes=["KEV entries are grouped by CISA date added; critical CVEs by NVD publication month in Malaysia time.",
                           "Critical means a published CVSS v3/v4 score of 9.0–10.0 in the NVD record; the scoring source is shown.",
                           "RSS headlines have limited history. Saved headlines accumulate locally; news claims and source coverage may be incomplete.",
                           "Vendor advisories include all source severities and publisher updates. Their ratings are shown separately from NVD scores.",
                           "Kali entries are official announcements, not per-package security advisories. Debian upstream guidance requires package/version checks for Kali.",
                           "CISA action dates are federal catalogue dates, not your organisation's remediation deadlines."])
