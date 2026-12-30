from portal_test_support import sign_in_client
"""Monthly boundary, source reliability, and exact-CVE correlation checks."""

import http.client
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from unittest.mock import Mock

from intel_status import (IntelStatus, KEV_MIRROR, KEV_URL, PRODUCT_SCHEMA, affected_products,
                          month_bounds, months_for, normalize_critical, parse_feed)
from portable_secops import PortableSecOpsHandler


NOW = datetime(2026, 12, 9, 6, tzinfo=timezone.utc)


def nvd_cve(identifier="CVE-2026-12345", score=9.8, version="3.1", published="2026-12-02T00:00:00.000"):
    group = {"3.1": "cvssMetricV31", "4.0": "cvssMetricV40"}[version]
    return dict(id=identifier, published=published, descriptions=[dict(lang="en", value="A test vulnerability.")],
                metrics={group: [dict(source="cna.example", type="Secondary", cvssData=dict(version=version, baseScore=score))]})


class QuietHandler(PortableSecOpsHandler):
    def log_message(self, *args):
        pass


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.intel = IntelStatus(self.root)

    def test_month_rollover_uses_malaysia_calendar(self):
        self.assertEqual(months_for(datetime(2026, 12, 31, 15, 59, tzinfo=timezone.utc))[0], "2026-12")
        months = months_for(datetime(2026, 12, 31, 16, tzinfo=timezone.utc))
        self.assertEqual(months[0], "2027-01")
        self.assertEqual(months[-1], "2026-02")

    def test_background_refresh_runs_without_a_browser_and_stops_cleanly(self):
        called = threading.Event()
        self.intel.snapshot = Mock(side_effect=lambda: called.set())
        self.intel.trends.tick = Mock()
        self.intel.threat.tick = Mock()
        self.intel.start()
        self.assertTrue(called.wait(1))
        self.intel.start()
        self.intel.stop()
        self.assertFalse(self.intel.monitor.is_alive())
        self.intel.snapshot.assert_called_once()
        self.intel.trends.tick.assert_called_once()
        self.intel.threat.tick.assert_called_once()

    def test_nvd_bounds_convert_to_utc_and_stop_at_current_time(self):
        start, end = month_bounds("2026-12", NOW)
        self.assertEqual(start.isoformat(), "2026-11-30T16:00:00+00:00")
        self.assertEqual(end, NOW)
        start, end = month_bounds("2026-11", NOW)
        self.assertEqual(end.isoformat(), "2026-11-30T15:59:59.999000+00:00")

    def test_critical_scoring_preserves_authority_and_excludes_rejected_or_lower_scores(self):
        cve = nvd_cve()
        cve["metrics"].update(nvd_cve(score=9.9, version="4.0")["metrics"])
        reading = normalize_critical(cve)
        self.assertEqual((reading["score"], reading["scoreVersion"], reading["scoreSource"]), (9.9, "4.0", "cna.example"))
        self.assertIsNone(normalize_critical(nvd_cve(score=8.9)))
        cve["vulnStatus"] = "Rejected"
        self.assertIsNone(normalize_critical(cve))

    def test_product_metadata_uses_affected_products_and_deduplicates_names(self):
        cve = nvd_cve()
        cve["affected"] = [dict(affectedData=[dict(vendor="Microsoft", product="Exchange_Server"),
                                              dict(vendor="microsoft", product="exchange server"),
                                              dict(vendor="Unknown", product="*"), dict(product=None)])]
        self.assertEqual(normalize_critical(cve)["products"], ["Microsoft · Exchange Server"])

    def test_legacy_product_metadata_ignores_context_cpes_and_handles_nested_escaped_names(self):
        cve = dict(configurations=[dict(nodes=[dict(cpeMatch=[
            dict(vulnerable=False, criteria="cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"),
            dict(vulnerable=True, criteria="cpe:2.3:a:example:gateway\\:console:*:*:*:*:*:*:*:*")],
            children=[dict(cpeMatch=[dict(vulnerable=True, criteria="cpe:2.3:h:fortinet:fortigate:*:*:*:*:*:*:*:*")])])])])
        self.assertEqual(affected_products(cve), ["example · gateway:console", "fortinet · fortigate"])

    def test_unrelated_description_mentions_do_not_become_product_metadata(self):
        cve = nvd_cve()
        cve["descriptions"] = [dict(lang="en", value="This application runs on Microsoft Windows.")]
        self.assertEqual(normalize_critical(cve)["products"], [])

    def test_nvd_paginates_both_score_versions_and_deduplicates_cves(self):
        first, second = nvd_cve(), nvd_cve("CVE-2026-23456", published="2026-11-30T18:00:00.000")
        pages = [dict(totalResults=2, vulnerabilities=[dict(cve=first)]),
                 dict(totalResults=2, vulnerabilities=[dict(cve=second)]),
                 dict(totalResults=1, vulnerabilities=[dict(cve=first)])]
        with patch.object(self.intel, "nvd_request", side_effect=pages) as request:
            data, _, warnings = self.intel.load_nvd("2026-12")
        self.assertTrue(data["complete"])
        self.assertEqual(data["productSchema"], PRODUCT_SCHEMA)
        self.assertEqual(len(data["entries"]), 2)
        self.assertFalse(warnings)
        self.assertEqual([call.args[0]["startIndex"] for call in request.call_args_list], [0, 1, 0])
        self.assertEqual(request.call_args_list[0].args[0]["pubStartDate"], "2026-11-30T16:00:00.000Z")

    def test_one_nvd_query_failure_marks_results_incomplete(self):
        with patch.object(self.intel, "nvd_request", side_effect=[OSError(), dict(totalResults=1, vulnerabilities=[dict(cve=nvd_cve(version="4.0"))])]):
            data, _, warnings = self.intel.load_nvd("2026-12")
        self.assertFalse(data["complete"])
        self.assertEqual(len(data["entries"]), 1)
        self.assertIn("incomplete", warnings[0])

    def test_kev_uses_official_mirror_when_primary_is_unavailable(self):
        catalog = dict(count=1, catalogVersion="test", dateReleased=NOW.isoformat(),
                       vulnerabilities=[dict(cveID="CVE-2026-12345", dateAdded="2026-12-01")])
        with patch("intel_status.fetch_bytes", side_effect=[OSError(), json.dumps(catalog).encode()]) as fetch:
            data, source, _ = self.intel.load_kev()
        self.assertEqual(source, KEV_MIRROR)
        self.assertEqual(fetch.call_args_list[0].args[0], KEV_URL)
        self.assertEqual(len(data["entries"]), 1)

    def test_rss_extracts_cves_without_rendering_html_and_rejects_unsafe_links(self):
        body = b'''<rss><channel><item><title>Critical test flaw</title><link>https://news.example/story</link>
        <pubDate>Wed, 09 Dec 2026 01:00:00 +0000</pubDate><description><![CDATA[<p>See CVE-2026-12345.</p><script>alert(1)</script>]]></description></item>
        <item><title>Bad link</title><link>javascript:alert(1)</link><pubDate>Wed, 09 Dec 2026 01:00:00 +0000</pubDate></item></channel></rss>'''
        stories = parse_feed(body, "Example publisher")
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["cves"], ["CVE-2026-12345"])
        self.assertTrue(stories[0]["reportedCritical"])
        self.assertNotIn("description", stories[0])
        with self.assertRaises(ValueError):
            parse_feed(b'<!DOCTYPE rss [<!ENTITY test "value">]><rss/>', "Test")

    def test_failed_update_keeps_last_successful_data_and_timestamp(self):
        self.intel.refresh("kev", lambda: (dict(entries=[]), KEV_URL, []))
        previous = self.intel.cached("kev")
        def fail():
            raise OSError("offline")
        self.intel.refresh("kev", fail)
        failed = self.intel.cached("kev")
        self.assertEqual(previous["fetchedAt"], failed["fetchedAt"])
        self.assertEqual(previous["data"], failed["data"])
        self.assertIn("error", failed)
        restored = IntelStatus(self.root).cached("kev")
        self.assertEqual(restored["fetchedAt"], previous["fetchedAt"])

    def test_saved_news_matches_exact_cves_and_preserves_reported_claims(self):
        def story(cves, **extra):
            return dict(title="Critical vulnerability coverage", url="https://news.example/" + str(cves), source="Test",
                        published="2026-12-03T00:00:00Z", cves=cves, reportedCritical=False, reportedKEV=False, **extra)
        records = {
            "kev": dict(data=dict(entries=[dict(cveID="CVE-2025-12345", dateAdded="2026-11-01")]), fetchedAt=NOW.isoformat()),
            "nvd-2026-12": dict(data=dict(entries=[normalize_critical(nvd_cve())], complete=True), fetchedAt=NOW.isoformat()),
            "news": dict(data=dict(stories=[story(["CVE-2025-12345"]), story(["CVE-2026-12345"]), story(["CVE-2026-99999"])], feeds={}), fetchedAt=NOW.isoformat()),
        }
        records["news"]["data"]["stories"].append(story(["CVE-2026-77777"]))
        records["news"]["data"]["stories"][-1]["reportedCritical"] = True
        with patch.object(self.intel, "schedule", side_effect=lambda key, *args: records.get(key, {})), patch("intel_status.datetime", wraps=datetime) as clock:
            clock.now.return_value = NOW
            payload = self.intel.snapshot("2026-12")
        self.assertEqual(payload["counts"], dict(kev=0, critical=1, news=3, advisories=None))
        self.assertEqual(payload["news"][0]["kevMatches"], ["CVE-2025-12345"])
        self.assertEqual(payload["news"][1]["criticalMatches"], ["CVE-2026-12345"])
        self.assertTrue(payload["news"][2]["reportedCritical"])
        self.assertEqual(payload["news"][2]["criticalMatches"], [])

    def test_products_join_news_and_catalogue_options_include_historical_products(self):
        cve = nvd_cve()
        cve["affected"] = [dict(affectedData=[dict(vendor="Microsoft", product="Exchange Server")])]
        story = dict(title="Critical report", url="https://news.example/story", source="Test", published="2026-12-03T00:00:00Z",
                     cves=[cve["id"]], reportedCritical=True, reportedKEV=False)
        records = {
            "kev": dict(data=dict(entries=[dict(cveID="CVE-2025-12345", dateAdded="2026-11-01", vendorProject="Unrelated", product="Old Product")])),
            "nvd-2026-12": dict(data=dict(entries=[normalize_critical(cve)], complete=True, productSchema=PRODUCT_SCHEMA)),
            "news": dict(data=dict(stories=[story], feeds={})),
        }
        with patch.object(self.intel, "schedule", side_effect=lambda key, *args: records.get(key, {})), patch("intel_status.datetime", wraps=datetime) as clock:
            clock.now.return_value = NOW
            payload = self.intel.snapshot("2026-12")
        self.assertEqual(payload["news"][0]["products"], ["Microsoft · Exchange Server"])
        self.assertIn("Microsoft · Exchange Server", payload["productOptions"])
        self.assertIn("Unrelated · Old Product", payload["productOptions"])
        self.assertIn("FortiGate", payload["productOptions"])
        self.assertIn("Cisco ISE", payload["productOptions"])
        self.assertFalse(payload["productMetadataPending"])

    def test_missing_kev_source_does_not_claim_cve_is_absent_from_kev(self):
        def record(key, *args):
            return dict(data=dict(entries=[normalize_critical(nvd_cve())], complete=True)) if key.startswith("nvd-") else {}
        with patch.object(self.intel, "schedule", side_effect=record):
            payload = self.intel.snapshot()
        self.assertIsNone(payload["critical"][0]["kev"])

    def test_missing_sources_have_unknown_counts_not_zero(self):
        with patch.object(self.intel, "schedule", return_value=dict(error="Offline")):
            payload = self.intel.snapshot()
        self.assertEqual(payload["counts"], dict(kev=None, critical=None, news=None, advisories=None))
        self.assertTrue(all(source["state"] == "unavailable" for source in payload["sources"]))

    def test_partial_results_retry_after_five_minutes(self):
        self.intel.records["nvd-2026-12"] = dict(data=dict(entries=[], complete=False), warnings=["Incomplete"],
                                                fetchedAt=(datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat())
        with patch("intel_status.threading.Thread") as thread:
            record = self.intel.schedule("nvd-2026-12", lambda: None, 21600, False)
        thread.return_value.start.assert_called_once()
        self.assertTrue(record["updating"])

    def test_old_nvd_cache_is_enriched_without_discarding_existing_data(self):
        self.intel.records["nvd-2026-12"] = dict(data=dict(entries=[normalize_critical(nvd_cve())], complete=True),
                                                fetchedAt=datetime.now(timezone.utc).isoformat())
        with patch("intel_status.threading.Thread") as thread:
            record = self.intel.schedule("nvd-2026-12", lambda: None, 21600, False)
        thread.return_value.start.assert_called_once()
        self.assertEqual(len(record["data"]["entries"]), 1)
        self.assertIn("Product metadata", record["warnings"][0])

    def test_current_product_cache_does_not_trigger_extra_nvd_requests(self):
        self.intel.records["nvd-2026-12"] = dict(data=dict(entries=[], complete=True, productSchema=PRODUCT_SCHEMA),
                                                fetchedAt=datetime.now(timezone.utc).isoformat())
        with patch("intel_status.threading.Thread") as thread:
            record = self.intel.schedule("nvd-2026-12", lambda: None, 21600, False)
        thread.assert_not_called()
        self.assertFalse(record["updating"])

    def test_monthly_advisory_jobs_wait_for_existing_vendor_collection(self):
        self.intel.jobs.add("advisories-2026-11")
        with patch("intel_status.threading.Thread") as thread:
            record = self.intel.schedule("advisories-2026-12", lambda: None, 1800, False)
        thread.assert_not_called()
        self.assertTrue(record["updating"])
        self.assertNotIn("advisories-2026-12", self.intel.jobs)

    def test_invalid_month_is_rejected_before_scheduling_fetches(self):
        for month in ("../../secrets", "2026-99", "2000-01"):
            with self.subTest(month=month), patch.object(self.intel, "schedule") as schedule:
                with self.assertRaises(ValueError):
                    self.intel.snapshot(month)
                schedule.assert_not_called()

    def test_http_endpoint_validates_month_and_rejects_cross_site_reads(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(self.root)))
        server.intelligence = self.intel
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        connection.request("GET", "/api/intelligence?month=invalid")
        response = connection.getresponse()
        self.assertEqual(response.status, 400)
        response.read()
        connection.request("GET", "/api/intelligence", headers={"Sec-Fetch-Site": "cross-site"})
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()


if __name__ == "__main__":
    unittest.main()
