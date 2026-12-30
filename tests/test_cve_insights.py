"""Applicability must keep versions, package identities, platform context and status distinct."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cve_insights import (build_insights, cna_components, distro_page_details,
                          explain_vector, github_details, nvd_details, redhat_details, registry_details)
from cve_lookup import CVELookup, LOOKUP_SCHEMA, normalize_nvd, normalize_registry, timestamp
from intel_status import IntelStatus


CVE = "CVE-2021-44228"


def source(key, details, **values):
    return dict(key=key, name=key, url="https://publisher.example/record", fetchedAt=timestamp(), state="found", details=details, **values)


def binding(part, vendor, product, **values):
    return dict(criteria=f"cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*", **values)


class InsightTests(unittest.TestCase):
    def test_os_context_is_not_promoted_to_a_vulnerable_os(self):
        cve = dict(configurations=[dict(operator="AND", nodes=[dict(cpeMatch=[
            binding("a", "example", "library", vulnerable=True, versionEndExcluding="2.0"),
            binding("o", "microsoft", "windows", vulnerable=False)])])])
        details = nvd_details(cve)
        data = build_insights([source("nvd", details)], [], "PUBLISHED")
        self.assertEqual(data["operatingSystems"], [])
        context = next(item for item in data["components"] if "windows" in item["name"])
        self.assertEqual(context["role"], "context")
        self.assertIn("combined configuration", " ".join(context["notes"]))

    def test_negated_applicability_remains_context(self):
        details = nvd_details(dict(configurations=[dict(negate=True, nodes=[dict(cpeMatch=[binding("o", "vendor", "system", vulnerable=True)])])]))
        self.assertEqual(details["components"][0]["role"], "context")
        self.assertFalse(build_insights([source("nvd", details)], [], "PUBLISHED")["operatingSystems"])

    def test_cpe_bounds_preserve_inclusivity_and_do_not_invent_a_fix(self):
        details = nvd_details(dict(configurations=[dict(nodes=[dict(cpeMatch=[binding("o", "vendor", "system", vulnerable=True, versionStartExcluding="1.0", versionEndIncluding="1.9")])])]))
        item = details["components"][0]
        self.assertEqual(item["version"], "> 1.0, ≤ 1.9")
        self.assertEqual(item["fixed"], "")
        self.assertEqual(item["kind"], "Operating system / firmware")
        self.assertEqual(build_insights([source("nvd", details)], [], "PUBLISHED")["operatingSystems"], ["vendor · system"])

    def test_cpe_escaped_names_and_runtime_are_preserved(self):
        cve = dict(configurations=[dict(cpeMatch=[dict(vulnerable=True, criteria=r"cpe:2.3:a:example:app\:core:1.2:*:*:*:*:java:*:*")])])
        item = nvd_details(cve)["components"][0]
        self.assertEqual(item["name"], "example · app:core")
        self.assertEqual(item["platforms"], ["java"])

    def test_cna_status_changes_and_default_are_preserved_without_version_comparison(self):
        affected = [dict(vendor="Example", product="Library", packageName="example:core", platforms=["Windows", "Linux"], defaultStatus="unaffected",
                         modules=["loader"], versions=[dict(version="1.0", lessThan="4.0", status="affected", versionType="custom", changes=[dict(at="2.0", status="unaffected"), dict(at="3.0", status="affected")])])]
        item = cna_components(affected)[0]
        self.assertEqual(item["package"], "example:core")
        self.assertEqual(item["version"], "≥ 1.0, < 4.0")
        self.assertEqual(item["fixed"], "")
        self.assertIn("2.0 → unaffected", " ".join(item["notes"]))
        self.assertIn("Default status", " ".join(item["notes"]))
        self.assertIn("loader", " ".join(item["notes"]))

    def test_modern_nvd_affected_data_and_cna_details_are_supported(self):
        affected = dict(vendor="Example", product="OS", cpes=["cpe:2.3:o:example:os:*:*:*:*:*:*:*:*"], versions=[dict(version="5", status="affected")])
        cve = dict(id=CVE, affected=[dict(source="vendor.example", affectedData=[affected])])
        self.assertEqual(normalize_nvd(cve)["details"]["components"][0]["kind"], "Operating system / firmware")
        record = dict(cveMetadata=dict(cveId=CVE, state="PUBLISHED"), containers=dict(cna=dict(affected=[affected], solutions=[dict(lang="en", value="<p>Install the vendor update.</p>")])))
        result = normalize_registry(record)["details"]
        self.assertEqual(result["components"][0]["version"], "5")
        self.assertEqual(result["remedies"][0]["text"], "Install the vendor update.")

    def test_github_matches_exact_cve_and_keeps_each_patched_branch(self):
        advisory = dict(cve_id=CVE, ghsa_id="GHSA-test", html_url="https://github.com/advisories/GHSA-test", summary="Example library vulnerability", vulnerabilities=[
            dict(package=dict(ecosystem="maven", name="example:core"), vulnerable_version_range=">= 1, < 2", first_patched_version="2"),
            dict(package=dict(ecosystem="maven", name="example:core"), vulnerable_version_range=">= 3, < 4", first_patched_version="4")])
        details, links, _ = github_details([dict(advisory, cve_id=CVE + "0"), advisory], CVE)
        self.assertEqual(len(details["components"]), 2)
        self.assertEqual([item["fixed"] for item in details["components"]], ["2", "4"])
        self.assertEqual(len(links), 1)
        data = build_insights([source("github", details)], [], "PUBLISHED")
        self.assertEqual(data["dependencies"], ["maven · example:core"])
        self.assertEqual(data["operatingSystems"], [])

    def test_withdrawn_github_advisory_keeps_link_without_active_claims(self):
        details, links, _ = github_details([dict(cve_id=CVE, html_url="https://github.com/advisories/withdrawn", withdrawn_at="2026-01-01", vulnerabilities=[dict(package=dict(name="old"))])], CVE)
        self.assertTrue(links)
        self.assertFalse(details["components"])

    def test_redhat_fixed_or_unknown_status_does_not_become_affected(self):
        details = redhat_details(dict(package_state=[dict(package_name="library", product_name="RHEL 9", fix_state="Not affected"), dict(package_name="other", product_name="RHEL 8", fix_state="Under investigation")]))
        self.assertEqual([item["role"] for item in details["components"]], ["unaffected", "unknown"])
        self.assertFalse(build_insights([source("redhat", details)], [], "PUBLISHED")["dependencies"])

    def test_distro_rowspan_keeps_package_and_release_associations(self):
        body = b'<table><tr><th>Package</th><th>Ubuntu Release</th><th>Status</th></tr><tr><td rowspan="2">lib-one</td><td>24.04 LTS</td><td>Fixed in 1.2-ubuntu1</td></tr><tr><td>22.04 LTS</td><td>Not affected</td></tr></table>'
        rows = distro_page_details(body, "ubuntu")["components"]
        self.assertEqual([item["package"] for item in rows], ["lib-one", "lib-one"])
        self.assertEqual(rows[0]["platforms"], ["Ubuntu · 24.04 LTS"])
        self.assertEqual(rows[1]["platforms"], ["Ubuntu · 22.04 LTS"])
        self.assertEqual(rows[0]["fixed"], "1.2-ubuntu1")
        self.assertTrue(all(item["role"] == "unaffected" for item in rows))

    def test_debian_current_version_is_not_called_first_patched_version(self):
        body = b'<table><tr><th>Source Package</th><th>Release</th><th>Version</th><th>Status</th></tr><tr><td>library ( PTS )</td><td>stable</td><td>9.0-1</td><td>fixed</td></tr><tr><td></td><td>testing</td><td>10.0-1</td><td>vulnerable</td></tr></table>'
        rows = distro_page_details(body, "debian")["components"]
        self.assertEqual(rows[0]["fixed"], "")
        self.assertIn("release package version", rows[0]["version"])
        self.assertEqual(rows[1]["package"], "library")
        self.assertEqual(rows[1]["role"], "affected")

    def test_ubuntu_extended_support_note_is_not_part_of_the_fixed_version(self):
        body = b'<table><tr><th>Package</th><th>Ubuntu Release</th><th>Status</th></tr><tr><td>library</td><td>16.04 LTS</td><td>Fixed in 1.2-ubuntu0.1~esm1 Ubuntu Pro Fix available with Ubuntu Pro.</td></tr></table>'
        result = distro_page_details(body, "ubuntu")["components"][0]
        self.assertEqual(result["fixed"], "1.2-ubuntu0.1~esm1")
        self.assertIn("Ubuntu Pro", result["status"])

    def test_cvss_v3_is_an_attributed_interpretation_not_an_exploit_claim(self):
        metric = dict(source="NVD", authority="vendor@example", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:L", stale=True)
        data = explain_vector(metric)
        self.assertEqual(data["conditions"][0]["value"], "Network")
        self.assertEqual(next(item for item in data["conditions"] if item["label"] == "User interaction")["value"], "Required")
        self.assertEqual([item["level"] for item in data["impacts"]], ["High", "None rated", "Low"])
        self.assertTrue(data["stale"])
        self.assertNotIn("remote code execution", json.dumps(data).lower())
        self.assertIsNone(explain_vector(dict(vector="CVSS:3.1/test")))

    def test_cvss_v4_keeps_subsequent_system_impact_separate(self):
        data = explain_vector(dict(vector="CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:A/VC:N/VI:H/VA:L/SC:H/SI:N/SA:N"))
        self.assertEqual(len(data["impacts"]), 6)
        self.assertEqual(data["impacts"][1]["system"], "Subsequent systems")
        self.assertIn("Required", data["conditions"][-1]["value"])

    def test_rejected_record_has_no_active_impact_or_component_claims(self):
        data = build_insights([source("nvd", dict(components=cna_components([dict(product="Old app", versions=[dict(version="1", status="affected")])])) )], [], "REJECTED")
        self.assertFalse(data["components"])
        self.assertIsNone(data["cvss"])
        self.assertIn("rejected", data["notes"][0])

    def test_stale_evidence_and_case_sensitive_package_identifiers_survive(self):
        details, _, _ = github_details([dict(cve_id=CVE, html_url="https://github.com/advisories/test", vulnerabilities=[dict(package=dict(ecosystem="go", name=name), vulnerable_version_range="< 2") for name in ["Example/pkg", "example/pkg"]])], CVE)
        s = source("github", details);s["state"] = "stale"
        data = build_insights([s], [], "PUBLISHED")
        self.assertEqual(len(data["dependencies"]), 2)
        self.assertTrue(data["components"][0]["sources"][0]["stale"])

    def test_old_cache_is_retained_while_new_metadata_refreshes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);cache = root / ".intel-cache";cache.mkdir()
            old = dict(cve=CVE, schema=1, checkedAt=timestamp(), sources=dict(nvd=dict(state="found", fetchedAt=timestamp(), data=dict(description="Saved description"))))
            (cache / f"lookup-{CVE}.json").write_text(json.dumps(old))
            intel = IntelStatus(root);intel.schedule = Mock(return_value={})
            lookup = CVELookup(root, intel)
            lookup._refresh = Mock()
            lookup.attempts[CVE] = time.monotonic()
            payload = lookup.snapshot(CVE)
            self.assertEqual(payload["description"], "Saved description")
            self.assertFalse(payload["insights"]["components"])
            lookup.attempts[CVE] = -10000
            lookup.snapshot(CVE)
            for _ in range(20):
                if lookup._refresh.called: break
                time.sleep(.01)
            lookup._refresh.assert_called_once_with(CVE)
            lookup.stop()


if __name__ == "__main__": unittest.main()
