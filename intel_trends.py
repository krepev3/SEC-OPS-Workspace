"""Calendar-year publication counts, collected asynchronously from public NVD data."""

from __future__ import annotations

import json
import logging
import math
import tempfile
import threading
import time
import urllib.error
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from intel_status import CVE_PATTERN, KEV_URL, MYT, NVD_URL, month_bounds, parse_time


SCHEMA = 1
BUCKETS = ("low", "medium", "high", "critical", "none", "unscored")


def years_for(now):
    year = now.astimezone(MYT).year
    return list(range(year, year - 5, -1))


def severity(cve):
    """One CVE, one bucket: highest supported published CVSS v3/v4 base score."""
    scores = []
    for group in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for metric in cve.get("metrics", {}).get(group, []):
            score = metric.get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and math.isfinite(score) and 0 <= score <= 10:
                scores.append(float(score))
    if not scores:
        return "unscored"
    score = max(scores)
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"


class YearlyTrends:
    CURRENT_TTL = 3600
    HISTORY_TTL = 86400
    MAX_PAGES = 25

    def __init__(self, intel):
        self.intel = intel
        self.lock = threading.RLock()
        self.pending = []
        self.attempts = {}
        self.forced = {}
        self.last_force = {}
        self.retry_until = 0.0
        self.active = None
        self.worker = None

    @staticmethod
    def key(month):
        return "trend-" + month

    def valid(self, record, month):
        data = record.get("data", {})
        counts = data.get("counts", {})
        try:
            return (data.get("schema") == SCHEMA and data.get("month") == month and data.get("complete") is True
                    and all(isinstance(counts.get(key), int) and not isinstance(counts[key], bool) and counts[key] >= 0 for key in BUCKETS)
                    and isinstance(data.get("total"), int) and not isinstance(data["total"], bool)
                    and data["total"] == sum(counts[key] for key in BUCKETS)
                    and month_bounds(month, datetime.now(timezone.utc))[0] <= parse_time(data["through"]) <= month_bounds(month, datetime.now(timezone.utc))[1]
                    and bool(record.get("fetchedAt")))
        except (ValueError, KeyError, TypeError):
            return False

    def due(self, month, now):
        record = self.intel.cached(self.key(month))
        if not self.valid(record, month) or record.get("error"):
            return True
        current = now.astimezone(MYT).strftime("%Y-%m")
        ttl = self.CURRENT_TTL if month == current else self.HISTORY_TTL
        fetched = parse_time(record["fetchedAt"])
        _, end = month_bounds(month, now)
        return (now.timestamp() - fetched.timestamp() >= ttl
                or (month < current and parse_time(record["data"]["through"]) < end)
                or fetched.timestamp() < self.forced.get(int(month[:4]), 0))

    def candidate(self, now):
        if time.monotonic() < self.retry_until:
            return None
        current = now.astimezone(MYT).strftime("%Y-%m")
        for year in list(self.pending):
            months = [f"{year}-{number:02d}" for number in range(12, 0, -1) if f"{year}-{number:02d}" <= current]
            due = [month for month in months if self.due(month, now)]
            if not due:
                self.pending.remove(year)
                continue
            for month in due:
                record = self.intel.cached(self.key(month))
                wait = 300 if record.get("error") else 60
                if time.monotonic() - self.attempts.get(month, float("-inf")) >= wait:
                    return year, month
        return None

    def ensure(self, year, force=False, foreground=True):
        now = datetime.now(timezone.utc)
        with self.lock:
            if force and time.monotonic() - self.last_force.get(year, float("-inf")) >= 60:
                self.forced[year] = now.timestamp()
                self.last_force[year] = time.monotonic()
            if year in self.pending and foreground:
                self.pending.remove(year)
            if year not in self.pending:
                self.pending.insert(0 if foreground else len(self.pending), year)
            if self.worker is None and not self.intel.stop_event.is_set() and self.candidate(now):
                self.worker = threading.Thread(target=self.run, name="intel-yearly", daemon=True)
                self.worker.start()

    def tick(self):
        now = datetime.now(timezone.utc)
        local = now.astimezone(MYT)
        self.ensure(local.year, foreground=False)
        # January must also close the final interval of the previous calendar year.
        if local.month == 1:
            previous = f"{local.year - 1}-12"
            record = self.intel.cached(self.key(previous))
            if self.valid(record, previous) and parse_time(record["data"]["through"]) < month_bounds(previous, now)[1]:
                self.ensure(local.year - 1, foreground=False)
        record = self.intel.cached("kev")
        start, _ = month_bounds(now.astimezone(MYT).strftime("%Y-%m"), now)
        if record.get("fetchedAt") and parse_time(record["fetchedAt"]) < start:
            self.intel.schedule("kev", self.intel.load_kev, 3600, True)

    def stop(self):
        if self.worker is not None:
            self.worker.join(timeout=1)

    def store(self, month, data):
        record = dict(data=data, fetchedAt=datetime.now(timezone.utc).isoformat(), source=NVD_URL, warnings=[])
        temporary = None
        try:
            self.intel.cache_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".trend-", suffix=".tmp", dir=self.intel.cache_root, delete=False) as stream:
                temporary = Path(stream.name)
                json.dump(record, stream, separators=(",", ":"))
            temporary.replace(self.intel.cache_root / (self.key(month) + ".json"))
        except OSError:
            record["warnings"] = ["Disk cache unavailable; yearly counts are held in memory."]
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        with self.intel.lock:
            self.intel.records[self.key(month)] = record

    def collect(self, month):
        start, end = month_bounds(month, datetime.now(timezone.utc))
        # Exactly the same millisecond interval is used for collection and its coverage label.
        end = parse_time(end.isoformat(timespec="milliseconds"))
        parameters = dict(pubStartDate=start.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                          pubEndDate=end.isoformat(timespec="milliseconds").replace("+00:00", "Z"), resultsPerPage=2000)
        seen, rejected, index, expected = {}, set(), 0, None
        rank = {name: position for position, name in enumerate(("unscored", "none", "low", "medium", "high", "critical"))}
        for page in range(self.MAX_PAGES):
            if self.intel.stop_event.is_set():
                raise InterruptedError("Portal stopping")
            payload = self.intel.nvd_request({**parameters, "startIndex": index}, timeout=45)
            records, total = payload.get("vulnerabilities"), payload.get("totalResults")
            if not isinstance(records, list) or not isinstance(total, int) or isinstance(total, bool) or total < 0 or payload.get("startIndex", index) != index:
                raise ValueError("Invalid NVD page")
            if expected is not None and total != expected:
                raise ValueError("NVD result count changed during collection; retry needed")
            expected = total
            for item in records:
                cve = item["cve"]
                identifier = cve["id"].upper()
                if not CVE_PATTERN.fullmatch(identifier) or not start <= parse_time(cve["published"]) <= end:
                    raise ValueError("CVE outside requested publication interval")
                bucket = severity(cve)
                if identifier not in seen or rank[bucket] > rank[seen[identifier]]:
                    seen[identifier] = bucket
                if str(cve.get("vulnStatus", "")).upper() in {"REJECT", "REJECTED"}:
                    rejected.add(identifier)
            index += len(records)
            with self.lock:
                if self.active and self.active["month"] == month:
                    self.active.update(pages=page + 1, records=len(seen), expected=expected)
            if index >= total:
                if len(seen) != total:
                    raise ValueError("NVD unique record count is incomplete")
                counts = Counter(bucket for identifier, bucket in seen.items() if identifier not in rejected)
                return dict(schema=SCHEMA, month=month, complete=True, through=end.isoformat(),
                            counts={name: counts[name] for name in BUCKETS}, total=sum(counts.values()), excludedRejected=len(rejected))
            if not records:
                raise ValueError("NVD pagination stopped before completion")
            # Give interactive CVE lookups a chance to acquire the shared NVD rate-limit lock.
            if self.intel.stop_event.wait(.1):
                raise InterruptedError("Portal stopping")
        raise ValueError("NVD page limit reached; month is incomplete")

    def run(self):
        try:
            while not self.intel.stop_event.is_set():
                with self.lock:
                    candidate = self.candidate(datetime.now(timezone.utc))
                    if candidate is None:
                        return
                    year, month = candidate
                    self.active = dict(year=year, month=month, pages=0, records=0)
                    self.attempts[month] = time.monotonic()
                try:
                    data = self.collect(month)
                    if self.intel.stop_event.is_set():
                        return
                    self.store(month, data)
                except InterruptedError:
                    return
                except Exception as error:
                    logging.warning("Yearly NVD collection for %s failed (%s)", month, type(error).__name__)
                    message = f"NVD returned HTTP {error.code}; retrying later." if isinstance(error, urllib.error.HTTPError) else "NVD request timed out; retrying later." if isinstance(error, TimeoutError) else "Yearly NVD collection is incomplete; retrying later."
                    with self.intel.lock:
                        self.intel.records[self.key(month)] = {**self.intel.cached(self.key(month)), "error": message}
                    if isinstance(error, OSError):
                        with self.lock:
                            self.retry_until = time.monotonic() + 300
                        return
                finally:
                    with self.lock:
                        self.active = None
        finally:
            with self.lock:
                self.worker = None

    def snapshot(self, value=None, force=False):
        now = datetime.now(timezone.utc)
        years = years_for(now)
        if value not in {None, ""} and (not str(value).isdigit() or len(str(value)) != 4 or int(value) not in years):
            raise ValueError("Choose a year within the last five calendar years.")
        year = int(value) if value not in {None, ""} else years[0]
        self.ensure(year, force)
        previous_kev = self.intel.cached("kev")
        current_start, _ = month_bounds(now.astimezone(MYT).strftime("%Y-%m"), now)
        new_month_kev = bool(previous_kev.get("fetchedAt") and parse_time(previous_kev["fetchedAt"]) < current_start)
        kev = self.intel.schedule("kev", self.intel.load_kev, 3600, force or new_month_kev)
        kev_state = self.intel.source_state(kev, "CISA KEV", KEV_URL)
        kev_counts, seen_kev = Counter(), set()
        for entry in kev.get("data", {}).get("entries", []):
            identifier, added = entry.get("cveID"), entry.get("dateAdded", "")
            if identifier not in seen_kev and len(added) == 10:
                kev_counts[added[:7]] += 1
                seen_kev.add(identifier)
        current = now.astimezone(MYT).strftime("%Y-%m")
        months = []
        with self.lock:
            active = dict(self.active) if self.active else None
            queued = year in self.pending
            retry_after = max(0, math.ceil(self.retry_until - time.monotonic()))
            running = self.worker is not None and self.worker.is_alive()
            if queued and not active and not retry_after:
                waits = [self.attempts.get(f"{year}-{number:02d}", float("-inf")) + 300 - time.monotonic()
                         for number in range(1, 13) if f"{year}-{number:02d}" <= current
                         and self.intel.cached(self.key(f"{year}-{number:02d}")).get("error")]
                retry_after = max(0, math.ceil(min(waits))) if waits else 0
        for number in range(1, 13):
            month = f"{year}-{number:02d}"
            future = month > current
            month_start, _ = month_bounds(month, now)
            kev_covered = bool(kev.get("data") and kev.get("fetchedAt") and parse_time(kev["fetchedAt"]) >= month_start)
            record = self.intel.cached(self.key(month))
            valid = not future and self.valid(record, month)
            refreshing = bool(active and active["month"] == month)
            state = "future" if future else "stale" if valid and self.due(month, now) else "partial" if valid and record.get("warnings") else "ready" if valid else "unavailable" if record.get("error") else "loading"
            counts = record["data"]["counts"] if valid else {}
            months.append(dict(month=month, future=future, monthToDate=month == current,
                               values={**{key: counts.get(key) for key in ("low", "medium", "high", "critical")},
                                       "kev": None if future or not kev_covered else kev_counts[month]},
                               nvd=dict(state=state, fetchedAt=record.get("fetchedAt"), through=record.get("data", {}).get("through") if valid else None,
                                        updating=refreshing, total=record.get("data", {}).get("total") if valid else None,
                                        unscored=counts.get("unscored"), none=counts.get("none"), messages=[*record.get("warnings", []), *([record["error"]] if record.get("error") else [])]),
                               kev=dict(state="future" if future else "loading" if not kev_covered and kev.get("data") else kev_state["state"], fetchedAt=kev_state["fetchedAt"], updating=kev_state["updating"])))
        available = sum(not month["future"] for month in months)
        collected = sum(month["nvd"]["total"] is not None for month in months)
        return dict(year=year, years=years, currentYear=years[0], currentMonth=current, checkedAt=now.isoformat(),
                    months=months, updating=bool((active and active["year"] == year) or (queued and running and not retry_after)),
                    active=active if active and active["year"] == year else None, retryAfter=retry_after,
                    progress=dict(collectedMonths=collected, availableMonths=available),
                    sources=dict(nvd=NVD_URL, kev=kev_state["url"]),
                    notes=["All products. The monthly product filter below applies to list cards, not this yearly chart.",
                           "NVD lines count unique non-rejected CVEs by publication month in Asia/Kuala_Lumpur, using the highest available CVSS v3/v4 base score from NVD/CNA records.",
                           "CISA KEV counts catalogue additions by dateAdded. KEV can overlap any severity line; do not sum the five lines as unique CVEs.",
                           "Unscored/v2-only and CVSS 0.0 records are reported separately in month details and are not plotted in Low/Medium/High/Critical.",
                           "The current month is month to date. Future and uncollected months stay blank; history reflects current published ratings, not frozen month-end reports."])
