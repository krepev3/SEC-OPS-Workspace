"""Exact-CVE lookup against public APIs and cached public advisory feeds only."""

from __future__ import annotations

import copy
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

from intel_status import (CVE_PATTERN, KEV_URL, affected_products, distinct_products,
                          fetch_bytes, parse_time, plain_text, product_label, safe_link)
from vendor_advisories import SOURCE_DEFINITIONS
from cve_insights import build_insights, distro_page_details, github_details, nvd_details, redhat_details, registry_details, row
from cve_remediation import build_remediation, patchlens_patches, redhat_patches


LOOKUP_SCHEMA = 3


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def identifier(value):
    value = str(value or "").strip().upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", value):
        raise ValueError("Enter a CVE ID, for example CVE-2021-44228.")
    return value


def references(items):
    result = {}
    # Red Hat sometimes groups multiple reference URLs in one newline-separated value.
    expanded = [part for item in items for part in (item.splitlines() if isinstance(item, str) else [item])]
    for item in expanded:
        url = item.get("url", "") if isinstance(item, dict) else item
        try:
            valid = isinstance(url, str) and not re.search(r"\s", url) and safe_link(url)
        except ValueError:
            valid = False
        if valid:
            reference = result.setdefault(url, dict(url=url, title=urllib.parse.urlsplit(url).hostname, tags=[]))
            for tag in (item.get("tags") or []) if isinstance(item, dict) else []:
                if isinstance(tag, str) and tag not in reference["tags"]: reference["tags"].append(tag[:100])
    return list(result.values())[:100]


def ratings(metrics, authority):
    result = []
    for metric in metrics:
        for key, value in metric.items():
            if not key.lower().startswith("cvss") or not isinstance(value, dict):
                continue
            score = value.get("baseScore")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
                result.append(dict(score=score, version=value.get("version", ""),
                                   vector=value.get("vectorString", ""),
                                   authority=metric.get("source") or authority,
                                   type=metric.get("type", "Publisher")))
    return result


def english(items):
    return plain_text(next((item.get("value", "") for item in items
                            if item.get("lang", "").lower().startswith("en")), ""))[:12000]


def record_date(value):
    # NVD timestamps omit a UTC suffix; send explicit offsets to every browser.
    return parse_time(value).isoformat() if value else None


def normalize_nvd(cve):
    return dict(title=cve.get("id", ""), description=english(cve.get("descriptions", [])),
                published=record_date(cve.get("published")), modified=record_date(cve.get("lastModified")),
                recordStatus=cve.get("vulnStatus", ""), products=affected_products(cve),
                ratings=ratings([item for group in cve.get("metrics", {}).values() for item in group], "NVD"),
                references=references(cve.get("references", [])), details=nvd_details(cve))


def normalize_registry(record):
    meta = record["cveMetadata"]
    cna = record.get("containers", {}).get("cna", {})
    containers = [cna, *record.get("containers", {}).get("adp", [])]
    authority = cna.get("providerMetadata", {}).get("shortName") or meta.get("assignerShortName", "CNA")
    description = english(cna.get("descriptions", [])) or english(cna.get("rejectedReasons", []))
    return dict(title=plain_text(cna.get("title", meta["cveId"])), description=description,
                published=record_date(meta.get("datePublished")), modified=record_date(meta.get("dateUpdated")),
                recordStatus=meta.get("state", ""),
                products=distinct_products(product_label(item.get("vendor", ""), item.get("product", ""))
                                           for item in cna.get("affected", [])),
                ratings=[rating for container in containers for rating in
                         ratings(container.get("metrics", []), container.get("providerMetadata", {}).get("shortName", authority))],
                references=references([ref for container in containers for ref in container.get("references", [])]), details=registry_details(record))


class AdvisoryPage(HTMLParser):
    """Extract public CVE descriptions and advisory links, never execute markup."""

    def __init__(self):
        super().__init__()
        self.title, self.heading, self.description, self.rows, self.links = [], [], [], [], []
        self.in_title = self.in_h1 = self.after_description = self.in_description = False
        self.row = self.cell = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "title": self.in_title = True
        if tag == "h1": self.in_h1 = True
        if tag == "h2": self.after_description = attrs.get("id") == "description"
        if tag == "p" and self.after_description: self.in_description = True
        if tag == "tr": self.row = []
        if tag in {"td", "th"}: self.cell = []
        if tag == "a" and attrs.get("href"): self.links.append(attrs["href"])

    def handle_endtag(self, tag):
        if tag == "title": self.in_title = False
        if tag == "h1": self.in_h1 = False
        if tag == "p" and self.in_description:
            self.in_description = self.after_description = False
        if tag in {"td", "th"} and self.cell is not None:
            if self.row is not None: self.row.append(" ".join(" ".join(self.cell).split()))
            self.cell = None
        if tag == "tr" and self.row:
            self.rows.append(self.row)
            self.row = None

    def handle_data(self, data):
        if self.in_title: self.title.append(data)
        if self.in_h1: self.heading.append(data)
        if self.in_description: self.description.append(data)
        if self.cell is not None: self.cell.append(data)


def normalize_page(body, cve, url, key):
    parser = AdvisoryPage()
    parser.feed(body.decode("utf-8", errors="replace"))
    if cve not in CVE_PATTERN.findall(" ".join(parser.title + parser.heading).upper()):
        raise ValueError("Source did not return the requested CVE page")
    description = plain_text(" ".join(parser.description))
    if key == "debian":
        description = next((row[1] for row in parser.rows if len(row) > 1 and row[0] == "Description"), "")
    wanted = r"/security/(?:USN-|notices/USN-)|/security/\d{4}/dsa-|/tracker/(?:DSA-|DLA-)"
    links = [urllib.parse.urljoin(url, link.strip()) for link in parser.links if re.search(wanted, link, re.I)]
    return dict(title=cve, description=description[:12000], references=references(links), details=distro_page_details(body, key))


LIVE_SOURCES = {
    "nvd": ("NVD", "https://nvd.nist.gov/vuln/detail/{cve}", "Live exact-CVE API · all severities and years"),
    "registry": ("CVE Program / CNA", "https://www.cve.org/CVERecord?id={cve}", "Live CVE registry record and assigning authority"),
    "github": ("GitHub Advisory Database", "https://github.com/advisories?query={cve}", "Live exact-CVE query · reviewed public advisories · up to 100 records; package ecosystems, vulnerable ranges and first patched releases"),
    "patchlens": ("PatchLens · Microsoft", "https://www.patchlens.io/", "Live exact-CVE API · Microsoft dataset"),
    "redhat": ("Red Hat CVE", "https://access.redhat.com/security/cve/{cve}", "Live Red Hat exact-CVE API"),
    "ubuntu": ("Ubuntu CVE", "https://ubuntu.com/security/{cve}", "Live Canonical CVE page and notice links"),
    "debian": ("Debian Security Tracker", "https://security-tracker.debian.org/tracker/{cve}", "Live Debian CVE page and advisory links"),
    "news": ("Google News search", "https://news.google.com/search?q=%22{cve}%22", "Live exact-phrase news search · headline metadata only"),
}


class CVELookup:
    TTL = 3600

    def __init__(self, project_root, intelligence):
        self.intel = intelligence
        self.cache_root = Path(project_root) / ".intel-cache"
        self.lock = threading.RLock()
        self.connections = threading.BoundedSemaphore(4)
        self.records, self.attempts, self.jobs, self.pending = {}, {}, set(), set()
        self.stopped = threading.Event()

    def stop(self):
        self.stopped.set()

    def load_source(self, key, cve):
        if key == "nvd":
            data = self.intel.nvd_request({"cveId": cve})
            for item in data.get("vulnerabilities", []):
                if item.get("cve", {}).get("id", "").upper() == cve:
                    return normalize_nvd(item["cve"])
            if data.get("totalResults") == 0: return None
            raise ValueError("Unexpected NVD response")
        if key == "registry":
            record = json.loads(fetch_bytes(f"https://cveawg.mitre.org/api/cve/{cve}"))
            if record.get("cveMetadata", {}).get("cveId", "").upper() != cve:
                raise ValueError("CVE registry response did not match")
            return normalize_registry(record)
        if key == "github":
            query = urllib.parse.urlencode(dict(cve_id=cve, type="reviewed", per_page=100))
            records = json.loads(fetch_bytes("https://api.github.com/advisories?" + query))
            if not isinstance(records, list): raise ValueError("Unexpected GitHub advisory response")
            details, links, headlines = github_details(records, cve)
            if not links: return None
            return dict(title=headlines[0] if headlines else cve, details=details, references=references(links))
        if key == "patchlens":
            record = json.loads(fetch_bytes(f"https://www.patchlens.io/api/v1/vulnerabilities/{cve}"))
            if record.get("cve_id", "").upper() != cve:
                raise ValueError("PatchLens response did not match")
            score = record.get("cvss_score")
            try: score = float(score)
            except (TypeError, ValueError): score = None
            return dict(title=plain_text(record.get("title", cve)), description=plain_text(record.get("description") or "")[:12000],
                        severity=record.get("severity"), published=record.get("patch_tuesday_date"),
                        products=distinct_products(product_label("Microsoft", product.get("product_name", "")) for product in record.get("products", [])),
                        ratings=[dict(score=score, version="", vector=record.get("cvss_vector") or "", authority="PatchLens / MSRC", type="Publisher")] if score is not None and 0 <= score <= 10 else [],
                        references=references([record.get("advisory_url", "")]),
                        details=dict(patches=patchlens_patches(record), components=[row(product.get("product_name", ""), platforms=[product.get("platform", "")],
                                                     status="Product listed", notes=["PatchLens product reference; version applicability requires the MSRC advisory."])
                                                 for product in record.get("products", [])[:100] if product.get("product_name")]))
        if key == "redhat":
            record = json.loads(fetch_bytes(f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve}.json"))
            # The public endpoint also serves JSON wrapped in a JSON string.
            if isinstance(record, str): record = json.loads(record)
            if not isinstance(record, dict) or record.get("name", "").upper() != cve:
                raise ValueError("Red Hat response did not match")
            cvss = record.get("cvss3", {})
            try: score = float(cvss.get("cvss3_base_score"))
            except (TypeError, ValueError): score = None
            return dict(title=cve, description=plain_text(" ".join(record.get("details", [])))[:12000],
                        severity=record.get("threat_severity"), published=record.get("public_date"),
                        products=distinct_products(item.get("product_name", "") for item in record.get("affected_release", [])),
                        ratings=[dict(score=score, version="3.1" if cvss.get("cvss3_scoring_vector", "").startswith("CVSS:3.1/") else "3", vector=cvss.get("cvss3_scoring_vector", ""), authority="Red Hat", type="Publisher")] if score is not None and 0 <= score <= 10 else [],
                        references=references(record.get("references", [])), details=dict(redhat_details(record), patches=redhat_patches(record)))
        if key in {"ubuntu", "debian"}:
            url = LIVE_SOURCES[key][1].format(cve=cve)
            return normalize_page(fetch_bytes(url), cve, url, key)
        if key == "news":
            query = urllib.parse.urlencode(dict(q=f'"{cve}"', hl="en-US", gl="US", ceid="US:en"))
            body = fetch_bytes("https://news.google.com/rss/search?" + query)
            if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
                raise ValueError("Unsupported feed declaration")
            root = ET.fromstring(body)
            if root.tag != "rss": raise ValueError("Expected RSS news search results")
            news = []
            for item in root.findall("./channel/item")[:40]:
                title, link = plain_text(item.findtext("title", "")), item.findtext("link", "")
                if title and safe_link(link):
                    mentions = {match.upper() for match in CVE_PATTERN.findall(title + " " + plain_text(item.findtext("description", "")))}
                    news.append(dict(title=title[:400], url=link, source=item.findtext("source", "Google News"),
                                     published=item.findtext("pubDate", ""), match="Exact CVE mention" if cve in mentions else "Related search result"))
            return dict(news=news)
        raise ValueError("Unknown source")

    def _cached(self, cve):
        if cve not in self.records:
            record = {}
            path = self.cache_root / f"lookup-{cve}.json"
            try:
                if not path.is_symlink() and path.stat().st_size < 4 * 1024 * 1024:
                    candidate = json.loads(path.read_text())
                    if candidate.get("schema") in {1, 2, LOOKUP_SCHEMA} and candidate.get("cve") == cve and isinstance(candidate.get("sources"), dict):
                        record = candidate
            except (OSError, ValueError, TypeError): pass
            # Keep active jobs; discard least recently used completed lookups.
            if len(self.records) >= 32:
                victim = next((key for key in self.records if key not in self.jobs), None)
                if victim:
                    self.records.pop(victim)
                    self.attempts.pop(victim, None)
                    self.pending.discard(victim)
            self.records[cve] = record
        else:
            self.records[cve] = self.records.pop(cve)
        return self.records[cve]

    def _refresh_source(self, key, cve):
        with self.connections:
            if self.stopped.is_set(): return
            try:
                data = self.load_source(key, cve)
                result = dict(state="found" if data is not None else "no_record", data=data or {}, fetchedAt=timestamp())
            except urllib.error.HTTPError as error:
                if error.code == 404 and key != "news":
                    result = dict(state="no_record", data={}, fetchedAt=timestamp())
                else:
                    result = dict(error=f"Source returned HTTP {error.code}; retry later.")
                error.close()
            except Exception:
                result = dict(error="Source could not be read; retry later.")
            with self.lock:
                sources = self.records[cve].setdefault("sources", {})
                if "error" in result:
                    sources[key] = {**sources.get(key, {}), **result}
                else:
                    sources[key] = result
                sources[key]["checkedAt"] = timestamp()
                sources[key]["updating"] = False

    def _refresh(self, cve):
        workers = [threading.Thread(target=self._refresh_source, args=(key, cve), daemon=True) for key in LIVE_SOURCES]
        for worker in workers: worker.start()
        for worker in workers: worker.join()
        with self.lock:
            if self.stopped.is_set():
                self.jobs.discard(cve)
                return
            record = self.records[cve]
            record.update(cve=cve, schema=LOOKUP_SCHEMA, checkedAt=timestamp())
            try:
                self.cache_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                path = self.cache_root / f"lookup-{cve}.json"
                temporary = self.cache_root / f".lookup-{cve}-{os.getpid()}.tmp"
                temporary.write_text(json.dumps(record))
                temporary.replace(path)
                files = sorted(self.cache_root.glob("lookup-CVE-*.json"), key=lambda item: item.stat().st_mtime, reverse=True)
                for old in files[128:]: old.unlink(missing_ok=True)
            except OSError: pass
            finally: self.jobs.discard(cve)

    def public_index(self, cve):
        """Read only the explicitly named caches of downloaded public feeds."""
        grouped = {key: [] for key in SOURCE_DEFINITIONS}
        stamps = {}
        for path in self.cache_root.glob("advisories-????-??.json"):
            if not re.fullmatch(r"advisories-\d{4}-\d{2}\.json", path.name): continue
            record = self.intel.cached(path.stem)
            data = record.get("data", {})
            for key, feed in data.get("feeds", {}).items():
                if feed.get("fetchedAt"):
                    stamps[key] = max(stamps.get(key, ""), feed["fetchedAt"])
            for entry in data.get("entries", []):
                key = entry.get("sourceKey")
                if key in grouped and cve in entry.get("cves", []): grouped[key].append(entry)
        sources, entries = [], {}
        for key, (name, url) in SOURCE_DEFINITIONS.items():
            for item in grouped[key]: entries[item.get("id") or item["url"]] = item
            sources.append(dict(key=f"index-{key}", name=f"{name} · saved feed", url=url,
                                scope="Indexed public feed history across all saved months; historical coverage is partial. Canonical records may link older advisories.",
                                state="indexed_match" if grouped[key] else "indexed_empty", fetchedAt=stamps.get(key),
                                count=len({item.get("id") or item["url"] for item in grouped[key]})))
        news_record = self.intel.cached("news")
        news = [dict(item, match="Exact CVE mention") for item in news_record.get("data", {}).get("stories", []) if cve in item.get("cves", [])]
        sources.append(dict(key="index-news", name="BleepingComputer / SecurityWeek / The Hacker News", url="https://www.bleepingcomputer.com/",
                            scope="Indexed public RSS headlines; limited feed window and collected history.",
                            state="indexed_match" if news else "indexed_empty", fetchedAt=news_record.get("fetchedAt"), count=len(news)))
        return sources, sorted(entries.values(), key=lambda item: item.get("updated") or item.get("published", ""), reverse=True)[:100], news[:40]

    def snapshot(self, value, force=False):
        cve = identifier(value)  # Validate before any public request or cache path.
        with self.lock:
            record = self._cached(cve)
            age = time.time() - parse_time(record["checkedAt"]).timestamp() if record.get("checkedAt") else float("inf")
            has_error = any(item.get("error") for item in record.get("sources", {}).values())
            wait = 300 if has_error else 60
            due = age >= self.TTL or force or has_error or cve in self.pending or record.get("schema") != LOOKUP_SCHEMA
            retry_ready = time.monotonic() - self.attempts.get(cve, float("-inf")) >= wait
            queued = due and retry_ready and cve not in self.jobs and len(self.jobs) >= 2
            if queued: self.pending.add(cve)
            if due and retry_ready and cve not in self.jobs and len(self.jobs) < 2 and not self.stopped.is_set():
                self.pending.discard(cve)
                self.jobs.add(cve)
                self.attempts[cve] = time.monotonic()
                for key in LIVE_SOURCES: record.setdefault("sources", {}).setdefault(key, {})["updating"] = True
                threading.Thread(target=self._refresh, args=(cve,), daemon=True).start()
            saved = copy.deepcopy(record)
            updating = cve in self.jobs or queued
            refresh_after = math.ceil(max(0, wait - (time.monotonic() - self.attempts.get(cve, float("-inf")))))
        sources = []
        for key, (name, url, scope) in LIVE_SOURCES.items():
            item = saved.get("sources", {}).get(key, {})
            state = item.get("state", "loading" if updating else "unavailable")
            if item.get("error"): state = "stale" if item.get("fetchedAt") else "unavailable"
            elif item.get("fetchedAt") and time.time() - parse_time(item["fetchedAt"]).timestamp() >= self.TTL: state = "stale"
            sources.append(dict(key=key, name=name, url=url.format(cve=cve), scope=scope, state=state,
                                fetchedAt=item.get("fetchedAt"), updating=item.get("updating", False),
                                error=item.get("error"), previousState=item.get("state"), **item.get("data", {})))
        kev = self.intel.schedule("kev", self.intel.load_kev, 3600, force)
        catalog = kev.get("data", {})
        kev_match = next((entry for entry in catalog.get("entries", []) if entry.get("cveID", "").upper() == cve), None)
        kev_state = ("listed" if kev_match else "not_listed") if catalog else "unknown"
        if kev.get("stale") and catalog: kev_state = "stale_" + kev_state
        sources.append(dict(key="kev", name="CISA KEV catalogue", url=kev.get("source") or KEV_URL,
                            scope="Complete downloaded CISA catalogue · exact CVE match", state=kev_state,
                            fetchedAt=kev.get("fetchedAt"), updating=kev.get("updating", False), error=kev.get("error")))
        indexed_sources, advisories, indexed_news = self.public_index(cve)
        sources.extend(indexed_sources)
        canonical = next((source for key in ("nvd", "registry", "redhat", "ubuntu", "debian", "patchlens")
                          for source in sources if source["key"] == key and source.get("description")), {})
        registry = next(source for source in sources if source["key"] == "registry")
        nvd = sources[0]
        status = registry.get("recordStatus") or nvd.get("recordStatus", "")
        if any(source.get("recordStatus", "").upper() in {"REJECTED", "REJECT"} for source in (registry, nvd)):
            status = "REJECTED"
        all_refs = {}
        all_ratings, products, stories = [], [], {}
        for source in sources:
            products.extend(source.get("products", []))
            for rating in source.get("ratings", []): all_ratings.append(dict(rating, source=source["name"], stale=source["state"] == "stale"))
            for ref in source.get("references", []):
                if ref["url"] not in all_refs: all_refs[ref["url"]] = dict(ref, sources=[])
                all_refs[ref["url"]]["sources"].append(source["name"])
            for story in source.get("news", []): stories[story["url"]] = story
        for story in indexed_news: stories[story["url"]] = story
        insights = build_insights(sources, all_ratings, status)
        return dict(cve=cve, checkedAt=timestamp(), updating=updating or kev.get("updating", False), queued=queued, refreshAfter=refresh_after,
                    description=canonical.get("description", ""), descriptionSource=canonical.get("name"),
                    title=registry.get("title") or cve, recordStatus=status, published=nvd.get("published") or registry.get("published"),
                    modified=nvd.get("modified") or registry.get("modified"), products=distinct_products(products),
                    insights=insights,
                    remediation=build_remediation(insights, sources, all_ratings, status, kev_state, kev_match),
                    ratings=all_ratings, kev=dict(state=kev_state, entry=kev_match, released=catalog.get("released")),
                    references=list(all_refs.values())[:150], advisories=advisories, news=list(stories.values())[:60], sources=sources)
