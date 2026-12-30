"""Remediation suggestions must preserve publisher scope and never invent a patch."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cve_insights import nvd_details, row
from cve_lookup import CVELookup, references, timestamp
from cve_remediation import build_remediation, deployment_type, patchlens_patches, redhat_patches
from intel_status import IntelStatus


def proof(stale=False):
    return dict(name="Publisher", url="https://vendor.example/advisory", fetchedAt="2026-12-12T08:00:00Z", stale=stale)


def component(**values):
    return dict(row("example:core", kind="Software package", package="example:core", ecosystem="maven", version=">= 1, < 2", status="Affected", **values), sources=[proof()])


def provider(key="registry", **values):
    return dict(key=key, name="Publisher", url="https://vendor.example/advisory", state="found", fetchedAt=timestamp(), **values)


def plan(components=(), **values):
    return build_remediation(dict(components=list(components), **values), [], [], "PUBLISHED")


class RemediationTests(unittest.TestCase):
    def test_first_fixes_remain_scoped_to_their_ranges_and_are_not_latest_claims(self):
        first = component(fixed="2")
        second = dict(first, version=">= 3, < 4", fixed="4")
        result = plan([first, second])
        self.assertEqual(len(result["targets"]), 1)
        self.assertEqual([(fix["range"], fix["version"]) for fix in result["targets"][0]["fixes"]], [(">= 1, < 2", "2"), (">= 3, < 4", "4")])
        self.assertIn("historical or superseded", result["steps"][1]["text"])
        self.assertIn("not a claim", result["notes"][0])

    def test_nvd_range_endpoint_is_not_a_recommended_patch(self):
        data = nvd_details(dict(configurations=[dict(cpeMatch=[dict(vulnerable=True, criteria="cpe:2.3:a:vendor:app:*:*:*:*:*:*:*:*", versionEndExcluding="9.9")])]))
        item = dict(data["components"][0], sources=[proof()])
        result = plan([item])
        self.assertEqual(result["targets"][0]["fixes"], [])
        self.assertEqual(result["state"], "advisory_review_needed")
        self.assertFalse(any("9.9" in step["text"] for step in result["steps"]))

    def test_unaffected_and_host_context_are_not_positive_patch_targets(self):
        context = dict(component(), role="context", status="Configuration context only")
        unaffected = dict(component(), role="unaffected", status="Not affected")
        self.assertFalse(plan([context, unaffected])["targets"])

    def test_fixed_distro_release_is_a_reference_without_marking_installed_software_affected(self):
        item = dict(row("lib-one", kind="Distribution package", ecosystem="Debian / APT", platforms=["Ubuntu 24.04"], status="Fixed in 1.2", role_value="unaffected", fixed="1.2"), sources=[proof()])
        target = plan([item])["targets"][0]
        self.assertFalse(target["affected"])
        self.assertEqual(target["ranges"], [])
        self.assertEqual(target["fixes"][0]["version"], "1.2")
        self.assertEqual(target["deploymentType"], "distribution")

    def test_legacy_distro_support_note_is_not_a_patch_version(self):
        item = dict(row("library", kind="Distribution package", status="Fixed in 1.2-ubuntu0.1 Ubuntu Pro Fix available", fixed="1.2-ubuntu0.1 Ubuntu Pro Fix available", role_value="unaffected"), sources=[proof()])
        target = plan([item])["targets"][0]
        self.assertEqual(target["fixes"][0]["version"], "1.2-ubuntu0.1")

    def test_deployment_type_does_not_treat_every_windows_application_as_microsoft(self):
        self.assertEqual(deployment_type(row("Vendor browser", platforms=["Windows"])), "application")
        self.assertEqual(deployment_type(row("Microsoft Windows Server", kind="Operating system / firmware")), "microsoft")
        self.assertEqual(deployment_type(row("vendor · firmware", kind="Operating system / firmware")), "firmware")
        self.assertEqual(deployment_type(component()), "dependency")

    def test_product_capitalization_merges_without_merging_case_sensitive_packages(self):
        first = dict(row("vendor · firmware", kind="Operating system / firmware", status="Affected"), sources=[proof()])
        second = dict(first, name="Vendor · Firmware")
        result = plan([first, second])
        self.assertEqual(len(result["targets"]), 1)
        self.assertEqual(result["targets"][0]["name"], "Vendor · Firmware")
        one = component();two = dict(one, name="Example:core")
        self.assertEqual(len(plan([one, two])["targets"]), 2)

    def test_dependency_steps_cover_rebuilds_and_transitive_dependencies(self):
        action = plan([component()])["deploymentActions"]["dependency"]["text"]
        for phrase in ["lockfile", "transitive", "Rebuild", "container images", "resolved dependency tree"]:
            self.assertIn(phrase, action)
        self.assertNotIn("sudo", action)

    def test_kev_priority_retains_publisher_action_and_reference_date(self):
        kev = dict(provider("kev"), state="listed")
        result = build_remediation(dict(components=[]), [kev], [], "PUBLISHED", "listed", dict(requiredAction="Apply vendor mitigations.", dueDate="2026-12-20"))
        self.assertIn("Prioritize", result["priority"]["label"])
        self.assertEqual(result["guidance"][0]["text"], "Apply vendor mitigations.")
        self.assertEqual(result["guidance"][0]["dueDate"], "2026-12-20")
        self.assertIsNotNone(result["guidance"][0]["source"])
        stale = build_remediation(dict(components=[]), [kev], [], "PUBLISHED", "stale_listed", dict(requiredAction="Check vendor."))
        self.assertIn("Refresh", stale["priority"]["label"])
        self.assertTrue(stale["priority"]["source"]["stale"])

    def test_critical_priority_requires_a_fresh_published_score(self):
        metric = dict(source="Publisher", authority="Vendor", score=9.8, stale=False)
        result = build_remediation(dict(components=[]), [provider()], [metric], "PUBLISHED")
        self.assertIn("critical", result["priority"]["label"])
        stale = build_remediation(dict(components=[]), [provider()], [dict(metric, stale=True)], "PUBLISHED")
        self.assertEqual(stale["priority"]["label"], "Assess deployment applicability")

    def test_vendor_guidance_is_not_rewritten_as_a_generated_workaround(self):
        remedy = dict(label="Vendor workaround", text="Disable the vendor-named feature according to the advisory.", authority="Vendor", source=proof())
        result = plan([component()], remedies=[remedy])
        self.assertEqual(result["guidance"][0]["text"], remedy["text"])
        self.assertEqual(result["guidance"][0]["kind"], "Publisher guidance")
        self.assertTrue(all("vendor-named" not in step["text"] for step in result["steps"]))

    def test_exposure_reduction_follows_known_access_path(self):
        network = plan([component()], cvss=dict(conditions=[dict(label="Attack access", value="Network")]))
        self.assertIn("trusted networks", network["exposureAdvice"])
        local = plan([component()], cvss=dict(conditions=[dict(label="Attack access", value="Local access")]))
        self.assertIn("physical access", local["exposureAdvice"])
        self.assertNotIn("Disable SSL VPN", network["exposureAdvice"])

    def test_rejected_record_suppresses_patch_plan_even_with_cached_fixes(self):
        result = build_remediation(dict(components=[component(fixed="2")]), [], [], "REJECTED", "listed", dict(requiredAction="Patch"))
        self.assertEqual(result["state"], "rejected")
        for field in ["targets", "patches", "guidance", "steps"]: self.assertFalse(result[field])

    def test_patchlens_kb_is_bound_to_its_product_and_msrc_reference(self):
        data = dict(advisory_url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-12345", products=[dict(product_name="Windows Server", platform="x64", kb_article=["KB5071234", "5072345"]), dict(product_name="Other", kb_article="CVE-2026-12345")])
        patches = patchlens_patches(data)
        self.assertEqual([item["identifier"] for item in patches], ["KB5071234", "KB5072345"])
        self.assertTrue(all(item["target"] == "Windows Server" for item in patches))
        result = build_remediation(dict(components=[]), [provider("patchlens", details=dict(patches=patches))], [], "PUBLISHED")
        self.assertFalse(result["targets"][0]["affected"])
        self.assertIn("microsoft", result["deploymentActions"])
        self.assertEqual(len(result["targets"][0]["patchReferences"]), 2)

    def test_redhat_advisory_build_is_not_called_first_patched_version(self):
        patches = redhat_patches(dict(affected_release=[dict(advisory="RHSA-2026:1234", package="library-1.2-3.el9", product_name="RHEL 9"), dict(advisory="https://untrusted/", package="other")]))
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0]["build"], "library-1.2-3.el9")
        result = build_remediation(dict(components=[]), [provider("redhat", details=dict(patches=patches))], [], "PUBLISHED")
        self.assertEqual(result["targets"][0]["fixes"], [])
        self.assertEqual(result["targets"][0]["deploymentType"], "distribution")

    def test_patch_reference_tags_survive_normalization_without_becoming_versions(self):
        refs = references([dict(url="https://vendor.example/fix", tags=["Patch", "Vendor Advisory"]), dict(url="javascript:alert(1)", tags=["Patch"])])
        self.assertEqual(len(refs), 1)
        result = build_remediation(dict(components=[]), [provider(references=refs)], [], "PUBLISHED")
        self.assertEqual(len(result["references"]), 1)
        self.assertEqual(result["references"][0]["label"], "Patch / Vendor Advisory")
        self.assertFalse(result["targets"])

    def test_stale_or_capped_data_remains_explicit_and_target_ids_are_stable(self):
        items = [dict(row("package-" + str(index), kind="Software package", package="pkg", status="Affected"), sources=[proof(stale=True)]) for index in range(90)]
        first = plan(items);second = plan(items)
        self.assertEqual(len(first["targets"]), 80)
        self.assertEqual(first["targets"][0]["id"], second["targets"][0]["id"])
        self.assertIn("capped", " ".join(first["notes"]))
        self.assertIn("stale", " ".join(first["notes"]))

    def test_explicit_update_reference_is_not_lost_behind_many_bundled_products(self):
        items = [dict(row("bundled-" + str(index), status="Affected"), sources=[proof()]) for index in range(90)]
        patches = patchlens_patches(dict(advisory_url="https://msrc.microsoft.com/", products=[dict(product_name="Windows Server", kb_article="KB5071234")]))
        result = build_remediation(dict(components=items), [provider("patchlens", details=dict(patches=patches))], [], "PUBLISHED")
        self.assertEqual(len(result["targets"]), 80)
        self.assertEqual(result["targets"][0]["name"], "Windows Server")

    def test_missing_metadata_provides_general_review_steps_without_false_fix(self):
        result = plan()
        self.assertEqual(result["state"], "advisory_review_needed")
        self.assertFalse(result["targets"])
        self.assertFalse(result["patches"])
        self.assertEqual(len(result["steps"]), 6)
        self.assertEqual(result["deploymentActions"], {})

    def test_version_two_cache_is_retained_with_read_only_remediation_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);cache = root / ".intel-cache";cache.mkdir()
            record = dict(schema=2, cve="CVE-2026-12345", checkedAt=timestamp(), sources=dict(nvd=dict(state="found", fetchedAt=timestamp(), data=dict(description="Saved record", details=dict(components=[row("app", status="Affected")])))))
            (cache / "lookup-CVE-2026-12345.json").write_text(json.dumps(record))
            intel = IntelStatus(root);intel.schedule = Mock(return_value={})
            lookup = CVELookup(root, intel);lookup.attempts["CVE-2026-12345"] = time.monotonic()
            payload = lookup.snapshot("CVE-2026-12345")
            self.assertEqual(payload["description"], "Saved record")
            self.assertEqual(payload["remediation"]["targets"][0]["name"], "app")
            self.assertEqual(payload["remediation"]["steps"][0]["id"], "confirm")
            lookup.stop()


if __name__ == "__main__": unittest.main()
