"""Read-only, source-attributed patch references and suggested remediation steps."""

from __future__ import annotations

import hashlib
import json
import re

from cve_insights import clean, names


MAX_TARGETS = 80
MAX_PATCHES = 100


def target_key(name, kind, ecosystem, platforms):
    # Package identifiers may be case-sensitive; product display capitalization is not an identity change.
    identity = name if kind in {"Software package", "Distribution package"} else name.casefold()
    value = [identity, kind, ecosystem, sorted(item.casefold() for item in platforms)]
    return hashlib.sha256(json.dumps(value, ensure_ascii=True).encode()).hexdigest()[:16]


def deployment_type(component):
    if component.get("kind") == "Distribution package": return "distribution"
    if component.get("kind") == "Software package": return "dependency"
    identity = component.get("name", "") + " " + " ".join(component.get("platforms", []))
    if re.search(r"\bwindows\b", identity, re.I) and (component.get("kind") == "Operating system / firmware" or re.search(r"\bmicrosoft\b", component.get("name", ""), re.I)):
        return "microsoft"
    if component.get("kind") in {"Operating system / firmware", "Hardware / appliance"}: return "firmware"
    return "application"


def evidence(source):
    return dict(name=source["name"], url=source["url"], fetchedAt=source.get("fetchedAt"), stale=source.get("state") == "stale")


def patchlens_patches(record):
    result = []
    for product in record.get("products", [])[:100]:
        articles = product.get("kb_article") or []
        if not isinstance(articles, list): articles = [articles]
        for article in articles[:20]:
            text = str(article or "").strip()
            identifiers = re.findall(r"\bKB\d{6,8}\b", text, re.I)
            if re.fullmatch(r"\d{6,8}", text): identifiers = ["KB" + text]
            for identifier in identifiers:
                result.append(dict(identifier=identifier.upper(), kind="Microsoft KB reference", target=clean(product.get("product_name"), 350),
                                   platforms=names([product.get("platform", "")]), url=record.get("advisory_url") or "https://msrc.microsoft.com/update-guide", build=""))
    return result[:MAX_PATCHES]


def redhat_patches(record):
    result = []
    for item in record.get("affected_release", [])[:MAX_PATCHES]:
        advisory = str(item.get("advisory") or "")
        if not re.fullmatch(r"RHSA-\d{4}:\d{3,7}", advisory): continue
        result.append(dict(identifier=advisory, kind="Red Hat security advisory", target=clean(item.get("package"), 350),
                           platforms=names([item.get("product_name", "")]), url="https://access.redhat.com/errata/" + advisory,
                           build=clean(item.get("package"), 350)))
    return result


def suggested_steps():
    return [
        dict(id="confirm", title="Confirm the affected deployment", text="Identify the installed product or package, running version, OS release, and enabled features. Match them to the publisher's affected range and configuration conditions before selecting a patch.", bullets=[]),
        dict(id="choose", title="Choose the current supported fix", text="Open the vendor advisory for your exact product and release branch. Use its current recommended security update. Published first-fixed versions below are CVE-specific references; they may be historical or superseded.", bullets=[]),
        dict(id="deploy", title="Apply the update for this component", text="Test compatibility and prepare recovery using your normal change process, then follow the applicable update path below.", bullets=[]),
        dict(id="mitigate", title="Reduce exposure while patching is pending", text="Use a publisher-provided workaround when available and confirm its scope and limitations. Apply temporary access restrictions appropriate to the vulnerable feature while arranging the supported fix. Respect any publisher or CISA restrictions on temporary mitigations.", bullets=[]),
        dict(id="verify", title="Verify the running fix", text="Confirm the version or build actually running after deployment against the vendor advisory. Complete any required restart or reboot, check service behavior, and repeat the relevant vulnerability or configuration check.", bullets=[]),
        dict(id="record", title="Record the result and review follow-up", text="Record the affected deployment, advisory, installed update, verification result, and any remaining workaround. If compromise is suspected, review vendor detection guidance and follow your incident-response process alongside patching.", bullets=[]),
    ]


DEPLOYMENT_ACTIONS = {
    "dependency": dict(label="Application dependency", text="Update the dependency declaration and lockfile to a supported fixed release. For a transitive dependency, update the parent dependency or use a compatible documented override. Rebuild and redeploy application artifacts and container images; verify the resolved dependency tree and bundled copies."),
    "distribution": dict(label="Linux distribution package", text="Apply the distribution's security package for the exact OS release and repository. Use the vendor's advisory or fixed build to account for backported fixes. Update affected base images and rebuild containers where applicable; follow the vendor's service restart or kernel reboot requirements."),
    "microsoft": dict(label="Microsoft product / Windows", text="Match the MSRC advisory and any listed KB reference to the product, Windows build, and architecture. Deploy the applicable supported security or cumulative update through your normal update tooling and follow its restart requirements."),
    "firmware": dict(label="Operating system / appliance firmware", text="Check the vendor remedy for the exact product or device model and release branch. Where an OS or firmware update is the published remedy, use the supported fixed release and follow the documented upgrade path, recovery guidance, and any high-availability or reboot procedure."),
    "application": dict(label="Application / bundled component", text="Apply the product vendor's supported update or documented configuration fix. When a library is bundled inside a third-party product, use that product's vendor guidance before replacing individual component files."),
}


def build_remediation(insights, sources, ratings, status, kev_state="unknown", kev_entry=None):
    """Build suggestions from published facts; never evaluate or modify a host."""
    if str(status).upper() in {"REJECTED", "REJECT"}:
        return dict(state="rejected", priority=dict(label="Review the rejected record", reason="The assigning authority rejected this identifier. Review its reason and any replacement CVE before selecting a patch.", source=None),
                    targets=[], patches=[], guidance=[], references=[], steps=[], deploymentActions={}, exposureAdvice="", notes=["No active patch plan is generated for a rejected CVE."])
    targets, patches, guidance, references = {}, {}, [], {}
    components = insights.get("components", [])
    for component in components:
        # Host context and explicitly unaffected entries must not turn into patch targets.
        if component.get("role") == "context": continue
        fixed = component.get("fixed", "")
        if fixed and component.get("kind") == "Distribution package":
            # Earlier cached Ubuntu rows included support-note prose after the version token.
            version = re.match(r"fixed in\s+([^\s,;]+)", component.get("status", ""), re.I)
            if version: fixed = version[1]
        if component.get("role") != "affected" and not fixed: continue
        key = target_key(component["name"], component["kind"], component.get("ecosystem", ""), component.get("platforms", []))
        target = targets.setdefault(key, dict(id=key, name=component["name"], kind=component["kind"], ecosystem=component.get("ecosystem", ""),
                                             platforms=component.get("platforms", []), deploymentType=deployment_type(component), affected=False, ranges=[], fixes=[], sources=[], patchReferences=[]))
        if target["name"].islower() and not component["name"].islower(): target["name"] = component["name"]
        if component.get("role") == "affected":
            target["affected"] = True
            target["ranges"].append(component.get("version", "Version range not supplied"))
        if fixed:
            fix = dict(version=fixed, range=component.get("version", ""), status=component.get("status", ""), sources=component.get("sources", []))
            if fix not in target["fixes"]: target["fixes"].append(fix)
        for source in component.get("sources", []):
            if source not in target["sources"]: target["sources"].append(source)
    for source in sources:
        proof = evidence(source)
        for patch in source.get("details", {}).get("patches", [])[:MAX_PATCHES]:
            key = json.dumps(patch, sort_keys=True)
            if key not in patches: patches[key] = dict(patch, sources=[])
            patches[key]["sources"].append(proof)
        for reference in source.get("references", []):
            tags = [tag for tag in reference.get("tags", []) if tag.casefold() in {"patch", "mitigation", "vendor advisory"}]
            if tags:
                entry = references.setdefault(reference["url"], dict(url=reference["url"], label=" / ".join(tags), sources=[]))
                if proof not in entry["sources"]: entry["sources"].append(proof)
    for patch in patches.values():
        if not patch.get("target"): continue
        distro = patch.get("kind") == "Red Hat security advisory"
        kind, ecosystem = ("Distribution package", "RPM") if distro else ("Product / component", "")
        key = target_key(patch["target"], kind, ecosystem, patch.get("platforms", []))
        target = targets.setdefault(key, dict(id=key, name=patch["target"], kind=kind, ecosystem=ecosystem, platforms=patch.get("platforms", []),
                                             deploymentType="distribution" if distro else "microsoft", affected=False, ranges=[], fixes=[], sources=[], patchReferences=[]))
        target["patchReferences"].append(patch)
        for proof in patch["sources"]:
            if proof not in target["sources"]: target["sources"].append(proof)
    guidance.extend(dict(item, kind="Publisher guidance") for item in insights.get("remedies", []))
    kev_source = next((source for source in sources if source.get("key") == "kev"), None)
    if kev_entry and kev_state in {"listed", "stale_listed"}:
        priority = dict(label="Prioritize confirmed affected deployments" if kev_state == "listed" else "Refresh KEV status and assess promptly",
                        reason="This CVE appears in the fetched CISA Known Exploited Vulnerabilities catalogue." + (" The catalogue result is stale." if kev_state == "stale_listed" else ""),
                        source=dict(evidence(kev_source), stale=kev_state == "stale_listed") if kev_source else None)
        if kev_entry.get("requiredAction"):
            guidance.insert(0, dict(label="CISA required action", kind="CISA catalogue guidance", text=clean(kev_entry["requiredAction"], 3000),
                                    authority="CISA", source=priority["source"], dueDate=clean(kev_entry.get("dueDate"), 30)))
    else:
        fresh = [metric for metric in ratings if not metric.get("stale") and isinstance(metric.get("score"), (int, float))]
        critical = next((metric for metric in fresh if metric["score"] >= 9), None)
        rating_source = next((source for source in sources if critical and source["name"] == critical.get("source")), None)
        priority = dict(label="Review the critical published rating" if critical else "Assess deployment applicability",
                        reason=(f"A published CVSS score of {critical['score']:.1f} warrants priority review of matching deployments." if critical else "Determine whether your installed product, version, and configuration match the source records. Missing KEV or fix data does not establish absence of risk."),
                        source=evidence(rating_source) if rating_source else None)
    # Keep explicit update references visible even when a widely bundled CVE has many product matches.
    ordered = sorted(targets.values(), key=lambda item: (not bool(item["fixes"] or item["patchReferences"]), item["deploymentType"] not in {"dependency", "distribution"}, not item["affected"], item["name"].casefold()))
    for target in ordered:
        target["ranges"] = names(target["ranges"])
    available_types = list(dict.fromkeys(item["deploymentType"] for item in ordered))
    cvss = insights.get("cvss") or {}
    access = next((item["value"] for item in cvss.get("conditions", []) if item["label"] == "Attack access"), "")
    if access in {"Network", "Adjacent network"}:
        exposure = "General exposure-reduction suggestion: limit access to the affected service or management interface to required trusted networks. Disable a feature only when the vendor identifies that workaround as applicable."
    elif access in {"Local access", "Physical access"}:
        exposure = "General exposure-reduction suggestion: restrict unnecessary local, administrative, or physical access according to the rated access path and vendor prerequisites."
    else:
        exposure = "Review the vendor's attack prerequisites and apply relevant temporary access controls while arranging the supported fix."
    notes = ["Published first-fixed versions and advisory builds are reference facts for this CVE, not a claim that they are the latest or currently supported release.",
             "A source reporting a fixed or unaffected release does not confirm the software installed in your environment. Verify the deployed version and vendor-specific conditions."]
    if len(ordered) > MAX_TARGETS: notes.append("Patch targets are capped; review the component list and source advisories for remaining products.")
    if any(source.get("stale") for target in ordered for source in target["sources"]): notes.append("Some patch-target evidence is stale. Refresh sources and check current vendor guidance before selecting an update.")
    if insights.get("notes"): notes.append("Source applicability data may be capped or incomplete; review Sources & coverage for collection limits.")
    known_fix = bool(patches or any(target["fixes"] for target in ordered) or any(item.get("label") == "Vendor solution" for item in guidance))
    return dict(state="references_available" if known_fix else "advisory_review_needed", priority=priority, targets=ordered[:MAX_TARGETS],
                patches=list(patches.values())[:MAX_PATCHES], guidance=guidance[:20], references=list(references.values())[:30],
                steps=suggested_steps(), deploymentActions={key: DEPLOYMENT_ACTIONS[key] for key in available_types}, exposureAdvice=exposure, notes=notes)
