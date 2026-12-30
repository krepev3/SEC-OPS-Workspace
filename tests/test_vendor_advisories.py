"""Source provenance, severity, dates, pagination, and outage behavior."""

import gzip
import json
import unittest
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

from vendor_advisories import (PRODUCT_ALIASES, collect_advisories, load_patchlens, load_ubuntu,
                               native_severity, parse_debian, parse_oracle, parse_vendor_rss)


def rss(title, body, date="Tue, 08 Dec 2026 12:00:00 +0000"):
    return f'''<rss><channel><item><title>{title}</title><link>https://vendor.example/advisory</link>
        <pubDate>{date}</pubDate><description><![CDATA[{body}]]></description></item></channel></rss>'''.encode()


class VendorAdvisoryTests(unittest.TestCase):
    def test_publisher_rating_wins_over_incidental_critical_wording(self):
        rating, score = native_severity("Critical vulnerabilities in a dependency. Security Impact Rating: High")
        self.assertEqual((rating, score), ("High", None))
        self.assertEqual(native_severity("CVSSv3 Score: 8.1"), ("High", 8.1))
        self.assertEqual(native_severity("A critical component has a flaw"), ("Not supplied", None))

    def test_cisco_feed_parses_non_rfc_date_and_ise_product_name(self):
        rows = parse_vendor_rss(rss("Cisco Identity Services Engine Vulnerability",
                                   "CVE-2026-10000 Security Impact Rating: High", "2026-12-08 19:25:19.0"), "cisco")
        self.assertEqual(rows[0]["published"], "2026-12-08")
        self.assertIn("Cisco · Identity Services Engine", rows[0]["products"])
        self.assertEqual(rows[0]["severity"], "High")
        self.assertEqual(rows[0]["cves"], ["CVE-2026-10000"])

    def test_fortinet_updates_and_firmware_names_are_retained(self):
        rows = parse_vendor_rss(rss("Example firmware issue", "FortiOS issue CVE-2026-10001. CVSSv3 Score: 8.1. Revised on 2026-12-08 00:00:00",
                                   "Wed, 18 Nov 2026 00:00:00 -0700"), "fortinet")
        self.assertEqual(rows[0]["published"], "2026-11-18")
        self.assertEqual(rows[0]["updated"], "2026-12-08")
        self.assertIn("Fortinet · FortiOS", rows[0]["products"])

    def test_kali_announcements_are_not_labelled_security_advisories(self):
        rows = parse_vendor_rss(rss("Kali Linux 2026.4 Release", "Official release announcement"), "kali")
        self.assertEqual(rows[0]["kind"], "announcement")
        self.assertEqual(rows[0]["cves"], [])
        self.assertIn("Linux · Kali Linux", rows[0]["products"])

    def test_debian_structured_advisories_retain_cves_and_do_not_claim_kali_applicability(self):
        body = b"[08 Dec 2026] DSA-9999-1 linux - security update\n\t{CVE-2026-10002 CVE-2026-10003}\n\t[stable] - linux 1.2.3\n"
        row = parse_debian(body)[0]
        self.assertEqual(row["cves"], ["CVE-2026-10002", "CVE-2026-10003"])
        self.assertEqual(row["severity"], "Not supplied")
        self.assertIn("Linux · Debian", row["products"])
        self.assertFalse(any("Kali" in product for product in row["products"]))

    def test_oracle_archive_uses_security_errata_and_utc_publication_day(self):
        message = b"""From example@example.invalid Mon Dec 1 00:00:00 2026
Subject: [El-errata] ELSA-2026-99999 Important: Oracle Linux 9 kernel security update
Date: Mon, 30 Nov 2026 21:57:12 -0800
Content-Type: text/plain; charset=utf-8

Oracle Linux Security Advisory ELSA-2026-99999
Related CVEs: CVE-2026-10004
From example@example.invalid Tue Dec 1 00:00:00 2026
Subject: [El-errata] ELEA-2026-99998 Oracle Linux enhancement update
Date: Tue, 01 Dec 2026 12:00:00 +0000

Non-security enhancement.
"""
        rows = parse_oracle(gzip.compress(message))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["published"], "2026-12-01")
        self.assertEqual(rows[0]["severity"], "Important")
        self.assertEqual(rows[0]["cves"], ["CVE-2026-10004"])
        self.assertNotIn("example@example.invalid", json.dumps(rows))

    def test_patchlens_paginates_and_preserves_its_provenance_and_vendor_link(self):
        calls = []
        def fetch(url):
            page = int(parse_qs(urlsplit(url).query)["page"][0])
            calls.append(page)
            indices = range(500) if page == 1 else [500]
            rows = [dict(cve_id=f"CVE-2026-{10000 + index}", title="Microsoft Windows example vulnerability", severity="Critical",
                         cvss_score="9.80", patch_tuesday_date="2026-11-10",
                         products=[dict(product_name="Windows 11")], advisory_url=f"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-{10000 + index}")
                    for index in indices]
            return json.dumps(dict(items=rows, total=501)).encode()
        rows, messages = load_patchlens("2026-11", fetch)
        self.assertEqual(calls, [1, 2])
        self.assertEqual(len(rows), 501)
        self.assertFalse(messages)
        self.assertIn("patchlens.io", rows[0]["url"])
        self.assertIn("msrc.microsoft.com", rows[0]["vendorUrl"])
        self.assertEqual(rows[0]["source"], "PatchLens · Microsoft")

    def test_empty_patchlens_month_reports_latest_available_date(self):
        def fetch(url):
            return json.dumps(dict(items=[dict(patch_tuesday_date="2026-11-10")]) if url.endswith("timeline") else dict(items=[], total=0)).encode()
        rows, messages = load_patchlens("2026-12", fetch)
        self.assertEqual(rows, [])
        self.assertIn("2026-11-10", messages[0])

    def test_ubuntu_paginates_to_the_month_boundary(self):
        calls = []
        def fetch(url):
            offset = int(parse_qs(urlsplit(url).query)["offset"][0])
            calls.append(offset)
            return json.dumps(dict(notices=[dict(id=f"USN-{offset + 1}-1", title="Example vulnerabilities",
                                                description="CVE-2026-10005", published="2026-12-08" if not offset else "2026-11-30")])).encode()
        rows, messages = load_ubuntu("2026-12", fetch)
        self.assertEqual(calls, [0, 20])
        self.assertFalse(messages)
        self.assertIn("Linux · Ubuntu", rows[0]["products"])

    def test_one_provider_failure_keeps_other_data_and_prior_provider_records(self):
        previous = dict(entries=[dict(id="oracle:old", sourceKey="oracle", published="2026-12-01", products=[], cves=[])],
                        feeds=dict(oracle=dict(fetchedAt="2026-12-01T00:00:00Z")))
        def fetch(url):
            if "redhat.com" in url:
                return rss("RHSA-2026:77: Moderate: example security update", "RHEL update")
            raise OSError("offline")
        data, _, warnings = collect_advisories("2026-12", previous, fetch, datetime(2026, 12, 9, tzinfo=timezone.utc))
        self.assertTrue(warnings)
        self.assertTrue(any(row["sourceKey"] == "redhat" for row in data["entries"]))
        self.assertTrue(any(row["id"] == "oracle:old" for row in data["entries"]))
        self.assertEqual(data["feeds"]["oracle"]["fetchedAt"], "2026-12-01T00:00:00Z")
        self.assertIn("error", data["feeds"]["oracle"])

    def test_all_provider_failures_do_not_become_a_successful_empty_catalogue(self):
        def fetch(url):
            raise OSError("offline")
        with self.assertRaises(ValueError):
            collect_advisories("2026-12", {}, fetch, datetime(2026, 12, 9, tzinfo=timezone.utc))

    def test_aliases_point_to_specific_product_families(self):
        self.assertIn("Fortinet · FortiOS", PRODUCT_ALIASES["FortiGate"])
        self.assertNotIn("Fortinet · FortiMail", PRODUCT_ALIASES["FortiGate"])
        self.assertIn("Cisco · Identity Services Engine", PRODUCT_ALIASES["Cisco ISE"])


if __name__ == "__main__":
    unittest.main()
