"""Public vendor feeds and Microsoft PatchLens metadata; no article bodies stored."""

from __future__ import annotations

import calendar
import email
import gzip
import html
import io
import json
import re
import queue
import threading
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.header import decode_header, make_header
from email.utils import parsedate_to_datetime


SOURCE_DEFINITIONS = {
    "patchlens": ("PatchLens · Microsoft", "https://www.patchlens.io/"),
    "ubuntu": ("Ubuntu Security Notices", "https://ubuntu.com/security/notices"),
    "debian": ("Debian Security Advisories", "https://www.debian.org/security/"),
    "oracle": ("Oracle Linux Security Advisories", "https://oss.oracle.com/pipermail/el-errata/"),
    "redhat": ("Red Hat Security Advisories", "https://access.redhat.com/security/security-updates/"),
    "cisco": ("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/publicationListing.x"),
    "fortinet": ("Fortinet PSIRT", "https://www.fortiguard.com/psirt"),
    "kali": ("Kali official announcements", "https://www.kali.org/"),
}
FEEDS = {
    "redhat": "https://access.redhat.com/security/data/metrics/rhsa.rss",
    "cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "fortinet": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "kali": "https://www.kali.org/rss.xml",
}
BASE_PRODUCTS = {
    "ubuntu": ["Linux · Ubuntu", "Canonical · Ubuntu"],
    "debian": ["Linux · Debian"],
    "oracle": ["Linux · Oracle Linux", "Oracle · Oracle Linux"],
    "redhat": ["Linux · Red Hat Enterprise Linux", "Red Hat · RHEL"],
    "kali": ["Linux · Kali Linux"],
    "cisco": ["Cisco · Security advisories"],
    "fortinet": ["Fortinet · PSIRT advisories"],
}
PRODUCT_ALIASES = {
    "FortiGate": ["Fortinet · FortiOS", "Fortinet · FortiGate"],
    "Fortinet · FortiGate": ["Fortinet · FortiOS", "Fortinet · FortiGate"],
    "Cisco ISE": ["Cisco · Identity Services Engine", "Cisco · ISE"],
    "ISE": ["Cisco · Identity Services Engine", "Cisco · ISE"],
    "RHEL": ["Red Hat Enterprise Linux", "Red Hat · RHEL"],
    "Oracle Linux": ["Linux · Oracle Linux", "Oracle · Oracle Linux"],
}
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)


def clean(value: str) -> str:
    value = html.unescape(html.unescape(str(value or "")))
    return " ".join(re.sub(r"<[^>]*>", " ", value).split())


def web_link(value: str) -> bool:
    url = urllib.parse.urlsplit(value)
    return url.scheme in {"http", "https"} and bool(url.netloc) and not (url.username or url.password)


def date_stamp(value: str) -> str:
    value = value.strip()
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        date = parsedate_to_datetime(value)
    return (date.astimezone(timezone.utc) if date.tzinfo is not None else date).date().isoformat()


def native_severity(text: str) -> tuple[str, float | None]:
    levels = r"(Critical|Important|High|Moderate|Medium|Low)"
    match = re.search(r"(?:Security\s+Impact\s+Rating|Severity|security impact of)\s*:?\s*" + levels, text, re.I)
    if not match:
        match = re.search(r"\b" + levels + r"\s*:", text, re.I)
    severity = match[1].capitalize() if match else "Not supplied"
    score_match = re.search(r"CVSS(?:v?[234](?:\.\d)?)?\s*(?:base\s*)?(?:score)?\s*:?\s*(10(?:\.0)?|[0-9](?:\.\d)?)\b", text, re.I)
    score = float(score_match[1]) if score_match else None
    if score is not None and severity == "Not supplied":
        severity = "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"
    return severity, score


def entry(source: str, identifier: str, title: str, url: str, published: str, *, body: str = "", products=(),
          updated: str | None = None, severity: str | None = None, score: float | None = None,
          cves=(), kind="advisory", vendor_url: str | None = None) -> dict:
    rating, parsed_score = native_severity(clean(title + " " + body))
    return dict(id=f"{source}:{identifier}", title=clean(title)[:400], url=url, sourceKey=source,
                source=SOURCE_DEFINITIONS[source][0], kind=kind, published=published, updated=updated,
                severity=severity or rating, score=score if score is not None else parsed_score,
                cves=sorted(set([*cves, *(item.upper() for item in CVE_RE.findall(title + " " + body))])),
                products=sorted(set([*BASE_PRODUCTS.get(source, []), *products]), key=str.casefold),
                vendorUrl=vendor_url if vendor_url and web_link(vendor_url) else None)


def parse_vendor_rss(body: bytes, source: str) -> list[dict]:
    if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
        raise ValueError("Unsupported feed declaration")
    root = ET.fromstring(body)
    items = [node for node in root.iter() if node.tag.rsplit("}", 1)[-1] in {"item", "entry"}]
    if not items:
        raise ValueError("No readable advisory items")
    found = []
    for item in items:
        fields = {}
        for child in item:
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "link" and (child.tag == "link" or child.tag.startswith("{http://purl.org/rss/")):
                fields.setdefault(tag, child.text or child.get("href", ""))
            elif tag != "link":
                fields[tag] = child.text or ""
        title, url = clean(fields.get("title", "")), fields.get("link", "").strip()
        if not title or not web_link(url):
            continue
        try:
            published = date_stamp(fields.get("pubDate") or fields.get("date") or fields.get("published") or "")
        except (ValueError, TypeError, OverflowError):
            continue
        description = clean(fields.get("description", "") + " " + fields.get("encoded", ""))
        updated = None
        revised = re.search(r"Revised on\s+(\d{4}-\d{2}-\d{2})", description, re.I)
        if revised:
            updated = revised[1]
        products = []
        if source == "cisco":
            products.append("Cisco · " + re.sub(r"\s+Vulnerabilit.*$", "", title, flags=re.I))
            if re.search(r"Identity Services Engine|\bISE\b", title, re.I):
                products.append("Cisco · Identity Services Engine")
        elif source == "fortinet":
            products.extend("Fortinet · " + product for product in re.findall(r"\bForti[A-Za-z0-9-]+\b", title + " " + description) if product.casefold() not in {"fortinet", "fortiguard"})
        elif source == "redhat":
            package = re.sub(r"^RHSA-[\d:]+:\s*(?:Critical|Important|Moderate|Low):\s*", "", title, flags=re.I)
            products.append("Red Hat · " + re.sub(r"\s+security.*$", "", package, flags=re.I))
        elif source == "kali":
            if not (CVE_RE.search(description) or re.search(r"security|release|update|kali linux \d{4}", title, re.I)):
                continue
        found.append(entry(source, fields.get("guid") or url, title, url, published, body=description,
                           products=products, updated=updated, kind="announcement" if source == "kali" else "advisory"))
    return found


def load_patchlens(month: str, fetch) -> tuple[list[dict], list[str]]:
    year, number = map(int, month.split("-"))
    end = f"{month}-{calendar.monthrange(year, number)[1]:02d}"
    found, messages = [], []
    for page in range(1, 7):
        parameters = dict(start_date=month + "-01", end_date=end, page=page, page_size=500)
        data = json.loads(fetch("https://www.patchlens.io/api/v1/vulnerabilities?" + urllib.parse.urlencode(parameters)))
        rows, total = data["items"], data["total"]
        if not isinstance(rows, list) or not isinstance(total, int):
            raise ValueError("Invalid PatchLens response")
        for row in rows:
            cve = row["cve_id"].upper()
            if not CVE_RE.fullmatch(cve):
                continue
            date = date_stamp(row["patch_tuesday_date"])
            products = ["Microsoft · " + product["product_name"] for product in row.get("products", []) if product.get("product_name")]
            try:
                score = float(row["cvss_score"]) if row.get("cvss_score") not in {None, ""} else None
            except (TypeError, ValueError):
                score = None
            url = "https://www.patchlens.io/?" + urllib.parse.urlencode(dict(start_date=month + "-01", end_date=end, search=cve))
            found.append(entry("patchlens", cve + ":" + date, row["title"], url, date,
                               products=products or ["Microsoft · Security updates"], severity=row.get("severity"),
                               score=score, cves=[cve], kind="aggregator", vendor_url=row.get("advisory_url")))
        if page * 500 >= total:
            if not total:
                timeline = json.loads(fetch("https://www.patchlens.io/api/v1/timeline"))
                latest = max((item["patch_tuesday_date"] for item in timeline.get("items", [])), default="unknown")
                messages.append(f"No PatchLens entries for {month}. Latest available patch date: {latest}.")
            return found, messages
        if not rows:
            raise ValueError("Incomplete PatchLens pagination")
    return found, ["PatchLens results are capped at 3,000 records; this month is incomplete."]


def load_ubuntu(month: str, fetch) -> tuple[list[dict], list[str]]:
    found = []
    for page in range(10):
        data = json.loads(fetch(f"https://ubuntu.com/security/notices.json?limit=20&offset={page * 20}"))
        notices = data["notices"]
        if not isinstance(notices, list):
            raise ValueError("Invalid Ubuntu response")
        for notice in notices:
            date = date_stamp(notice["published"])
            products = ["Ubuntu · " + re.sub(r"\s+(vulnerabilit\w*|regression).*$", "", notice["title"], flags=re.I)]
            found.append(entry("ubuntu", notice["id"], notice["id"] + ": " + notice["title"],
                               "https://ubuntu.com/security/notices/" + notice["id"], date,
                               body=notice.get("description", ""), products=products))
        if not notices or min(date_stamp(notice["published"]) for notice in notices)[:7] < month:
            return found, []
    return found, ["Ubuntu history is capped at the latest 200 notices; older months may be incomplete."]


def parse_debian(body: bytes) -> list[dict]:
    text = body.decode("utf-8", errors="replace")
    headers = list(re.finditer(r"(?m)^\[(\d{2} [A-Za-z]{3} \d{4})\]\s+(DSA-\d+-\d+)\s+(.+)$", text))
    if not headers:
        raise ValueError("Invalid Debian DSA list")
    found = []
    for index, match in enumerate(headers):
        block = text[match.end():headers[index + 1].start() if index + 1 < len(headers) else len(text)]
        title = match[3]
        package = title.split(" - ")[0]
        found.append(entry("debian", match[2], match[2] + " " + title,
                           "https://security-tracker.debian.org/tracker/" + match[2],
                           datetime.strptime(match[1], "%d %b %Y").date().isoformat(), body=block,
                           products=["Debian · " + package], severity="Not supplied"))
    return found


def parse_oracle(body: bytes) -> list[dict]:
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as archive:
        raw = archive.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError("Oracle archive is too large")
    found = []
    for block in re.split(br"(?m)^From [^\n]+\n", raw)[1:]:
        message = email.message_from_bytes(block)
        title = str(make_header(decode_header(message.get("Subject", ""))))
        identifier = re.search(r"\bELSA-\d{4}-\d+\b", title)
        if not identifier:
            continue  # Exclude bug-fix/enhancement-only errata.
        parts = message.walk() if message.is_multipart() else [message]
        text = " ".join((part.get_payload(decode=True) or b"").decode(part.get_content_charset() or "utf-8", errors="replace")
                        for part in parts if part.get_content_type() == "text/plain")
        try:
            date = date_stamp(message["Date"])
        except (ValueError, TypeError, OverflowError):
            continue
        found.append(entry("oracle", identifier[0], re.sub(r"^\[El-errata\]\s*", "", title, flags=re.I),
                           "https://linux.oracle.com/errata/" + identifier[0] + ".html", date,
                           body=text, products=["Oracle · " + re.sub(r"^.*?(Oracle Linux.*)$", r"\1", title, flags=re.I)]))
    return found


def collect_advisories(month: str, previous: dict, fetch, now: datetime) -> tuple[dict, str, list[str]]:
    """Keep successful source data when another provider is unavailable."""
    def load(key):
        if key == "patchlens":
            return load_patchlens(month, fetch)
        if key == "ubuntu":
            return load_ubuntu(month, fetch)
        if key == "debian":
            return parse_debian(fetch("https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list")), []
        if key == "oracle":
            year, number = map(int, month.split("-"))
            url = f"https://oss.oracle.com/pipermail/el-errata/{year}-{calendar.month_name[number]}.txt.gz"
            return parse_oracle(fetch(url)), []
        return parse_vendor_rss(fetch(FEEDS[key]), key), []

    def collect(key):
        try:
            rows, messages = load(key)
            # Archive records for the requested month, including publisher updates.
            rows = [row for row in rows if row["published"][:7] == month or (row.get("updated") or "")[:7] == month]
            return key, rows, dict(fetchedAt=now.isoformat(), messages=messages, count=len(rows))
        except Exception:
            feed = previous.get("feeds", {}).get(key, {})
            rows = [row for row in previous.get("entries", []) if row["sourceKey"] == key]
            return key, rows, {**feed, "error": "Advisory source unavailable; prior records are retained."}

    entries = {row["id"]: row for row in previous.get("entries", [])}
    feeds, failures = {}, []
    results = queue.Queue()
    slots = threading.Semaphore(4)
    def worker(key):
        with slots:
            results.put(collect(key))
    for key in SOURCE_DEFINITIONS:
        threading.Thread(target=worker, args=(key,), name=f"advisory-{key}", daemon=True).start()
    for _ in SOURCE_DEFINITIONS:
        key, rows, feed = results.get()
        feeds[key] = feed
        if feed.get("error"):
            failures.append(f"{SOURCE_DEFINITIONS[key][0]} is unavailable.")
        for row in rows:
            if row["published"] <= now.date().isoformat():
                entries[row["id"]] = row
    retained = sorted(entries.values(), key=lambda row: (row.get("updated") or row["published"], row["id"]), reverse=True)[:6000]
    if all(feed.get("error") for feed in feeds.values()):
        raise ValueError("All advisory sources are unavailable")
    return dict(entries=retained, feeds=feeds), "Vendor advisories and PatchLens", failures
