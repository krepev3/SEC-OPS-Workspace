from portal_test_support import sign_in_client
"""External-only lookup: exact IDs, authority, failures, history and API guards."""

import http.client
import json
import tempfile
import threading
import time
import unittest
import urllib.error
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from cve_lookup import (CVELookup, LIVE_SOURCES, identifier, normalize_nvd,
                        normalize_page, normalize_registry, references, timestamp)
from intel_status import IntelStatus
from portable_secops import PortableSecOpsHandler


CVE = "CVE-2021-44228"


def nvd(score=5.4):
    return dict(id=CVE, published="2021-12-10T00:00:00Z", vulnStatus="Analyzed",
                descriptions=[dict(lang="en", value="An older, noncritical CVE description.")],
                metrics=dict(cvssMetricV31=[dict(source="nvd@nist.gov", type="Primary",
                                                 cvssData=dict(version="3.1", baseScore=score, vectorString="CVSS:3.1/test"))]),
                references=[dict(url="https://vendor.example/advisory")])


class QuietHandler(PortableSecOpsHandler):
    def log_message(self, *args): pass


class LookupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.intel = IntelStatus(self.root)
        self.intel.schedule = Mock(return_value=dict(data=dict(entries=[], released="2026-12-08"), fetchedAt=timestamp()))
        self.lookup = CVELookup(self.root, self.intel)
        self.addCleanup(self.lookup.stop)

    def completed(self, sources):
        self.lookup.records[CVE] = dict(cve=CVE, checkedAt=timestamp(), sources=sources)
        self.lookup.attempts[CVE] = time.monotonic()

    def test_validation_normalizes_and_rejects_urls_paths_or_unicode_digits_before_io(self):
        self.assertEqual(identifier("  cve-2021-44228  "), CVE)
        for value in ["", "../CVE-2021-44228", "https://example.com/CVE-2021-44228", "CVE-2021-123", "CVE-٢٠٢١-44228", CVE + "/"]:
            with self.assertRaises(ValueError): self.lookup.snapshot(value)
        self.intel.schedule.assert_not_called()
        self.assertFalse(self.lookup.jobs)

    def test_nvd_keeps_old_noncritical_cves_all_scores_and_publisher(self):
        data = nvd()
        data["metrics"]["cvssMetricV40"] = [dict(source="vendor.example", type="Secondary", cvssData=dict(version="4.0", baseScore=7.2))]
        result = normalize_nvd(data)
        self.assertEqual(result["published"][:4], "2021")
        self.assertEqual([rating["score"] for rating in result["ratings"]], [5.4, 7.2])
        self.assertEqual(result["ratings"][0]["authority"], "nvd@nist.gov")
        self.assertEqual(result["ratings"][0]["type"], "Primary")

    def test_exact_nvd_query_has_no_month_or_severity_constraints(self):
        self.intel.nvd_request = Mock(return_value=dict(totalResults=1, vulnerabilities=[dict(cve=nvd())]))
        self.assertEqual(self.lookup.load_source("nvd", CVE)["description"], nvd()["descriptions"][0]["value"])
        self.intel.nvd_request.assert_called_once_with(dict(cveId=CVE))
        self.intel.nvd_request.return_value = dict(totalResults=0, vulnerabilities=[])
        self.assertIsNone(self.lookup.load_source("nvd", CVE))

    def test_nvd_dates_without_offsets_are_explicitly_utc(self):
        cve = nvd()
        cve["published"] = "2021-12-10T01:15:00.000"
        self.assertEqual(normalize_nvd(cve)["published"], "2021-12-10T01:15:00+00:00")

    def test_mismatched_api_record_is_failure_not_a_match(self):
        with patch("cve_lookup.fetch_bytes", return_value=json.dumps(dict(cve_id="CVE-2021-442280")).encode()):
            with self.assertRaises(ValueError): self.lookup.load_source("patchlens", CVE)

    def test_redhat_accepts_wrapped_json_and_splits_reference_lines(self):
        record = dict(name=CVE, details=["Red Hat description."], cvss3=dict(cvss3_base_score="9.8", cvss3_scoring_vector="CVSS:3.1/test"),
                      references=["https://access.redhat.com/advisory\nhttps://vendor.example/fix"])
        with patch("cve_lookup.fetch_bytes", return_value=json.dumps(json.dumps(record)).encode()):
            result = self.lookup.load_source("redhat", CVE)
        self.assertEqual(result["description"], "Red Hat description.")
        self.assertEqual(len(result["references"]), 2)
        self.assertEqual(result["ratings"][0]["score"], 9.8)

    def test_rejected_registry_keeps_reason_and_explicit_status(self):
        record = dict(cveMetadata=dict(cveId=CVE, state="REJECTED", assignerShortName="Example"),
                      containers=dict(cna=dict(rejectedReasons=[dict(lang="en", value="Duplicate of another identifier.")])))
        normalized = normalize_registry(record)
        self.assertEqual(normalized["recordStatus"], "REJECTED")
        self.assertIn("Duplicate", normalized["description"])
        self.completed(dict(registry=dict(state="found", data=normalized, fetchedAt=timestamp())))
        self.assertEqual(self.lookup.snapshot(CVE)["recordStatus"], "REJECTED")

    def test_page_parser_uses_exact_record_heading_and_plain_description(self):
        ubuntu = b'<title>CVE-2021-44228 | Ubuntu</title><h2 id="description">Description</h2><p>A <b>real</b> description.</p><h2>Status</h2><p>Unrelated content</p><a href="/security/notices/USN-123-1">Notice</a>'
        result = normalize_page(ubuntu, CVE, "https://ubuntu.com/security/" + CVE, "ubuntu")
        self.assertEqual(result["description"], "A real description.")
        self.assertEqual(result["references"][0]["url"], "https://ubuntu.com/security/notices/USN-123-1")
        debian = b'<title>CVE-2021-44228</title><table><tr><td>Name</td><td>CVE-2021-44228</td></tr><tr><td>Description</td><td>Debian description.</td></tr></table>'
        self.assertEqual(normalize_page(debian, CVE, "https://security-tracker.debian.org/tracker/" + CVE, "debian")["description"], "Debian description.")
        with self.assertRaises(ValueError): normalize_page(b'<title>Service unavailable</title>', CVE, "https://ubuntu.com/", "ubuntu")

    def test_untrusted_reference_links_are_filtered_and_never_fetched(self):
        result = references(["javascript:alert(1)", "https://user:password@example.com/", "file:///etc/passwd", "https://[broken", "https://vendor.example/fix", "https://vendor.example/fix"])
        self.assertEqual([item["url"] for item in result], ["https://vendor.example/fix"])

    def test_public_advisory_index_crosses_months_and_matches_exact_ids_only(self):
        cache = self.root / ".intel-cache"
        cache.mkdir()
        good = dict(id="cisco:old", sourceKey="cisco", source="Cisco PSIRT", title="Old advisory", url="https://sec.cloudapps.cisco.com/advisory", cves=[CVE], published="2021-12-10")
        unrelated = dict(good, id="cisco:prefix", cves=[CVE + "0"])
        (cache / "advisories-2021-12.json").write_text(json.dumps(dict(data=dict(entries=[good, unrelated], feeds={}), fetchedAt=timestamp())))
        # A similarly structured private assessment is outside the allowed feed filenames.
        (self.root / "assessment.json").write_text(json.dumps(dict(entries=[dict(good, id="private")])) )
        sources, entries, _ = self.lookup.public_index(CVE)
        self.assertEqual([item["id"] for item in entries], ["cisco:old"])
        self.assertEqual(next(item for item in sources if item["key"] == "index-cisco")["state"], "indexed_match")
        self.assertIn("partial", sources[0]["scope"])

    def test_kev_checks_whole_catalogue_outside_selected_month(self):
        entry = dict(cveID=CVE, dateAdded="2021-12-10", requiredAction="Apply vendor updates.")
        self.intel.schedule.return_value = dict(data=dict(entries=[entry]), fetchedAt=timestamp(), stale=True)
        self.completed({})
        data = self.lookup.snapshot(CVE)
        self.assertEqual(data["kev"]["state"], "stale_listed")
        self.assertEqual(data["kev"]["entry"]["dateAdded"], "2021-12-10")
        self.intel.schedule.return_value = dict(error="offline")
        self.assertEqual(self.lookup.snapshot(CVE)["kev"]["state"], "unknown")

    def test_failed_source_preserves_cached_description_marks_it_stale(self):
        stamp = timestamp()
        self.completed(dict(nvd=dict(state="found", data=normalize_nvd(nvd()), fetchedAt=stamp, updating=True)))
        self.lookup.load_source = Mock(side_effect=OSError("offline"))
        self.lookup._refresh_source("nvd", CVE)
        data = self.lookup.snapshot(CVE)
        source = next(item for item in data["sources"] if item["key"] == "nvd")
        self.assertEqual(source["state"], "stale")
        self.assertEqual(source["fetchedAt"], stamp)
        self.assertIn("older", data["description"])
        self.assertTrue(data["ratings"][0]["stale"])

    def test_outage_is_not_reported_as_no_record(self):
        self.completed({})
        self.lookup.load_source = Mock(side_effect=urllib.error.HTTPError("https://source.example/", 503, "Unavailable", {}, None))
        self.lookup._refresh_source("registry", CVE)
        data = self.lookup.snapshot(CVE)
        source = next(item for item in data["sources"] if item["key"] == "registry")
        self.assertEqual(source["state"], "unavailable")
        self.assertIn("503", source["error"])
        self.assertFalse(data["description"])

    def test_successful_404_is_source_scoped_no_record(self):
        self.completed({})
        self.lookup.load_source = Mock(side_effect=urllib.error.HTTPError("https://source.example/", 404, "Missing", {}, None))
        self.lookup._refresh_source("patchlens", CVE)
        source = next(item for item in self.lookup.snapshot(CVE)["sources"] if item["key"] == "patchlens")
        self.assertEqual(source["state"], "no_record")
        self.assertNotEqual(source["state"], "unavailable")

    def test_progressive_requests_deduplicate_and_limit_concurrent_lookups(self):
        started, release = threading.Event(), threading.Event()
        def hold(cve):
            started.set()
            release.wait(2)
            with self.lookup.lock: self.lookup.jobs.discard(cve)
        with patch.object(self.lookup, "_refresh", side_effect=hold) as refresh:
            try:
                first = self.lookup.snapshot(CVE)
                self.assertTrue(started.wait(1))
                self.lookup.snapshot(CVE)
                self.lookup.snapshot("CVE-2024-21762")
                queued = self.lookup.snapshot("CVE-2024-38063")
                self.assertTrue(first["updating"])
                self.assertTrue(queued["queued"])
                self.assertEqual(len(self.lookup.jobs), 2)
                self.assertLessEqual(refresh.call_count, 2)
            finally: release.set()

    def test_completed_cache_survives_restart_and_refresh_is_throttled(self):
        self.completed({})
        self.lookup.load_source = Mock(return_value=dict(description="Public description."))
        self.lookup.jobs.add(CVE)
        self.lookup._refresh(CVE)
        restored = CVELookup(self.root, self.intel)
        self.addCleanup(restored.stop)
        with patch.object(restored, "_refresh") as refresh:
            self.assertEqual(restored.snapshot(CVE)["description"], "Public description.")
            refresh.assert_not_called()
        with patch.object(self.lookup, "_refresh") as refresh:
            self.lookup.snapshot(CVE, force=True)
            refresh.assert_not_called()

    def test_endpoint_validation_origin_guard_and_static_asset(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(Path(__file__).resolve().parents[1])))
        server.cve_lookup = self.lookup
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
        self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        connection.request("GET", "/api/cve-lookup?cve=invalid")
        response = connection.getresponse()
        self.assertEqual(response.status, 400)
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        response.read()
        connection.request("GET", "/api/cve-lookup?cve=" + CVE, headers={"Sec-Fetch-Site": "cross-site"})
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()
        connection.request("GET", "/cve-lookup.js")
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        response.read()
        self.intel.schedule.assert_not_called()
        self.completed(dict(nvd=dict(state="found", data=normalize_nvd(nvd()), fetchedAt=timestamp())))
        connection.request("GET", "/api/cve-lookup?cve=cve-2021-44228")
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        data = json.loads(response.read())
        self.assertEqual(data["cve"], CVE)
        self.assertIn("older", data["description"])


if __name__ == "__main__": unittest.main()
