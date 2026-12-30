from portal_test_support import sign_in_client
"""Yearly trends must preserve date scopes, count each CVE once, and never fill gaps with zero."""

import http.client
import json
import tempfile
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timezone
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from intel_status import IntelStatus
from intel_trends import BUCKETS, SCHEMA, severity, years_for
from portable_secops import PortableSecOpsHandler


NOW = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)


def cve(identifier="CVE-2026-10001", score=9.8, version="3.1", published="2026-12-02T00:00:00Z", **values):
    group = {"3.0": "cvssMetricV30", "3.1": "cvssMetricV31", "4.0": "cvssMetricV40", "2.0": "cvssMetricV2"}[version]
    return dict(id=identifier, published=published, metrics={group: [dict(cvssData=dict(baseScore=score, version=version))]}, **values)


def reading(month="2026-12", through=None, **counts):
    buckets = {name: counts.get(name, 0) for name in BUCKETS}
    return dict(schema=SCHEMA, month=month, complete=True, through=through or NOW.isoformat(), counts=buckets, total=sum(buckets.values()))


class QuietHandler(PortableSecOpsHandler):
    def log_message(self, *args):
        pass


class TrendTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.intel = IntelStatus(self.root)
        self.trends = self.intel.trends
        self.intel.schedule = Mock(return_value=dict(data=dict(entries=[]), fetchedAt=NOW.isoformat()))
        self.trends.ensure = Mock()

    def test_cvss_boundaries_and_highest_supported_rating(self):
        for score, expected in [(0, "none"), (.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"), (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10.0, "critical")]:
            self.assertEqual(severity(cve(score=score)), expected)
        item = cve(score=5.5)
        item["metrics"].update(cve(score=9.8, version="4.0")["metrics"])
        self.assertEqual(severity(item), "critical")
        item = cve(score=4)
        item["metrics"]["cvssMetricV31"][0]["type"] = "Primary"
        item["metrics"]["cvssMetricV31"].append(dict(type="Secondary", source="cna.example", cvssData=dict(baseScore=9.8, version="3.1")))
        self.assertEqual(severity(item), "critical")
        self.assertEqual(severity(cve(score=10, version="2.0")), "unscored")
        for value in [True, float("nan"), float("inf"), "9.8", -1, 11]:
            self.assertEqual(severity(cve(score=value)), "unscored")

    def test_publication_bounds_use_myt_and_rejected_records_are_excluded(self):
        records = [cve(published="2026-11-30T16:00:00Z"), cve("CVE-2024-20002", score=4), cve("CVE-2026-30003", score=10, vulnStatus="Rejected"), cve("CVE-2026-40004", score=10, version="2.0")]
        self.intel.nvd_request = Mock(return_value=dict(totalResults=4, startIndex=0, vulnerabilities=[dict(cve=item) for item in records]))
        with patch("intel_trends.datetime", wraps=datetime) as clock:
            clock.now.return_value = NOW
            result = self.trends.collect("2026-12")
        self.assertEqual(result["counts"], dict(low=0, medium=1, high=0, critical=1, none=0, unscored=1))
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["excludedRejected"], 1)
        parameters = self.intel.nvd_request.call_args.args[0]
        self.assertEqual(parameters["pubStartDate"], "2026-11-30T16:00:00.000Z")
        self.assertEqual(parameters["pubEndDate"], "2026-12-12T09:00:00.000Z")

    def test_pagination_and_duplicate_metric_records_do_not_double_count(self):
        self.intel.nvd_request = Mock(side_effect=[
            dict(totalResults=2, startIndex=0, vulnerabilities=[dict(cve=cve(score=4))]),
            dict(totalResults=2, startIndex=1, vulnerabilities=[dict(cve=cve("CVE-2026-20002", score=7))])])
        result = self.trends.collect("2026-12")
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["counts"]["medium"], 1)
        self.assertEqual([call.args[0]["startIndex"] for call in self.intel.nvd_request.call_args_list], [0, 1])
        self.intel.nvd_request = Mock(return_value=dict(totalResults=1, vulnerabilities=[dict(cve=cve(score=4)), dict(cve=cve(score=9.8))]))
        result = self.trends.collect("2026-12")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["counts"]["critical"], 1)

    def test_incomplete_changed_and_wrong_month_pages_never_publish_partial_counts(self):
        cases = [
            [dict(totalResults=2, vulnerabilities=[dict(cve=cve())]), dict(totalResults=3, startIndex=1, vulnerabilities=[])],
            [dict(totalResults=2, vulnerabilities=[dict(cve=cve())]), dict(totalResults=2, startIndex=1, vulnerabilities=[])],
            [dict(totalResults=1, vulnerabilities=[dict(cve=cve(published="2026-11-30T15:59:59.999Z"))])],
            [dict(totalResults=1, vulnerabilities=[dict(cve=cve()), dict(cve=cve("not-a-cve"))])],
        ]
        for pages in cases:
            with self.subTest(pages=pages):
                self.intel.nvd_request = Mock(side_effect=pages)
                with self.assertRaises((ValueError, KeyError)):
                    self.trends.collect("2026-12")
                self.assertFalse(self.intel.cached(self.trends.key("2026-12")).get("data"))

    def test_empty_complete_month_is_zero_but_uncollected_is_unknown(self):
        self.intel.nvd_request = Mock(return_value=dict(totalResults=0, vulnerabilities=[]))
        self.trends.store("2026-12", self.trends.collect("2026-12"))
        payload = self.trends.snapshot("2026")
        self.assertEqual(payload["months"][11]["values"]["critical"], 0)
        self.assertIsNone(payload["months"][0]["values"]["critical"])
        self.assertEqual(payload["progress"]["collectedMonths"], 1)

    def test_kev_additions_are_separate_deduplicated_and_not_cve_publication_counts(self):
        self.intel.schedule.return_value = dict(data=dict(entries=[
            dict(cveID="CVE-2020-10001", dateAdded="2026-02-03"),
            dict(cveID="CVE-2020-10001", dateAdded="2026-02-03"),
            dict(cveID="CVE-2026-20002", dateAdded="2026-12-01")]), fetchedAt=NOW.isoformat())
        with patch("intel_trends.datetime", wraps=datetime) as clock:
            clock.now.return_value = NOW
            payload = self.trends.snapshot("2026")
        self.assertEqual(payload["months"][1]["values"]["kev"], 1)
        self.assertEqual(payload["months"][11]["values"]["kev"], 1)
        self.assertIsNone(payload["months"][1]["values"]["low"])
        self.assertTrue(any("overlap" in note for note in payload["notes"]))

    def test_year_rollover_future_gaps_and_previous_month_finalization(self):
        self.assertEqual(years_for(datetime(2026, 12, 31, 15, 59, tzinfo=timezone.utc))[0], 2026)
        next_year = datetime(2026, 12, 31, 16, 0, tzinfo=timezone.utc)
        self.assertEqual(years_for(next_year)[0], 2027)
        self.intel.records[self.trends.key("2026-12")] = dict(data=reading(through="2026-12-31T15:59:00Z", critical=2), fetchedAt="2026-12-31T15:59:01Z")
        with patch("intel_trends.datetime", wraps=datetime) as clock:
            clock.now.return_value = next_year
            self.assertTrue(self.trends.valid(self.intel.records[self.trends.key("2026-12")], "2026-12"))
            self.assertTrue(self.trends.due("2026-12", next_year))
            payload = self.trends.snapshot()
            self.trends.tick()
        self.assertTrue(any(call.args[0] == 2026 for call in self.trends.ensure.call_args_list))
        self.assertTrue(any(call.args[0] == 2027 for call in self.trends.ensure.call_args_list))
        self.assertEqual(payload["year"], 2027)
        self.assertFalse(payload["months"][0]["future"])
        self.assertTrue(payload["months"][1]["future"])
        self.assertIsNone(payload["months"][1]["values"]["kev"])
        self.assertIsNone(payload["months"][1]["values"]["critical"])

    def test_cache_survives_restart_and_failed_worker_retains_previous_counts(self):
        self.trends.store("2026-12", reading(critical=2, unscored=3))
        restored = IntelStatus(self.root).trends
        self.assertEqual(restored.intel.cached(self.trends.key("2026-12"))["data"]["counts"]["critical"], 2)
        self.trends.pending = [2026]
        self.trends.candidate = Mock(return_value=(2026, "2026-12"))
        self.trends.collect = Mock(side_effect=urllib.error.HTTPError("https://nvd.example", 429, "rate", {}, None))
        self.trends.run()
        record = self.intel.cached(self.trends.key("2026-12"))
        self.assertEqual(record["data"]["counts"]["critical"], 2)
        self.assertIn("429", record["error"])
        self.assertGreater(self.trends.retry_until, time.monotonic())
        self.assertIsNone(self.trends.worker)

    def test_new_month_does_not_treat_a_previous_months_kev_snapshot_as_observed_zero(self):
        stamp = "2026-12-31T15:59:00Z"
        self.intel.records["kev"] = dict(data=dict(entries=[]), fetchedAt=stamp)
        self.intel.schedule.return_value = dict(data=dict(entries=[]), fetchedAt=stamp, updating=True)
        with patch("intel_trends.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2026, 12, 31, 16, 0, 1, tzinfo=timezone.utc)
            payload = self.trends.snapshot()
            self.trends.tick()
        self.assertIsNone(payload["months"][0]["values"]["kev"])
        self.assertEqual(payload["months"][0]["kev"]["state"], "loading")
        self.assertTrue(self.intel.schedule.call_args.args[3])

    def test_invalid_year_has_no_outbound_work(self):
        for value in ["2026/../", "1900", "9999", "bad", "2026.0", " 2026"]:
            with self.assertRaises(ValueError):
                self.trends.snapshot(value)
        self.trends.ensure.assert_not_called()
        self.intel.schedule.assert_not_called()

    def test_endpoint_reuses_fetch_site_gate_and_returns_read_only_counts(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(self.root)))
        server.intelligence = self.intel
        thread = threading.Thread(target=server.serve_forever, daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        connection.request("GET", "/api/intelligence-trends?year=2026", headers={"Sec-Fetch-Site": "cross-site"})
        response = connection.getresponse();response.read();self.assertEqual(response.status, 403)
        self.trends.ensure.assert_not_called()
        connection.request("GET", "/api/intelligence-trends?year=2026")
        response = connection.getresponse();payload = json.loads(response.read());self.assertEqual(response.status, 200)
        self.assertEqual(len(payload["months"]), 12)
        connection.request("GET", "/api/intelligence-trends?year=9999")
        response = connection.getresponse();response.read();self.assertEqual(response.status, 400)


if __name__ == "__main__":
    unittest.main()
