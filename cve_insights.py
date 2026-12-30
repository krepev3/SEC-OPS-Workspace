"""Source-attributed CVE applicability and CVSS explanations; no asset inference."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser

from intel_status import plain_text, product_label


MAX_ROWS = 240
KINDS = {"o": "Operating system / firmware", "a": "Application / component", "h": "Hardware / appliance"}
WEAKNESSES = {
    "CWE-22": "Path traversal: crafted paths may reach files outside the intended directory.",
    "CWE-78": "OS command injection: untrusted input can influence operating-system commands.",
    "CWE-79": "Cross-site scripting: untrusted content can execute in a user's browser.",
    "CWE-89": "SQL injection: untrusted input can alter database queries.",
    "CWE-94": "Code injection: untrusted input can influence executable code.",
    "CWE-125": "Out-of-bounds read: software reads beyond an intended memory boundary.",
    "CWE-200": "Information exposure: sensitive information can reach an unauthorized party.",
    "CWE-287": "Improper authentication: identity checks may fail to establish who is accessing a resource.",
    "CWE-306": "Missing authentication: a critical function lacks an authentication check.",
    "CWE-352": "Cross-site request forgery: a browser can be induced to send an unwanted authenticated request.",
    "CWE-400": "Resource exhaustion: resource use can disrupt availability.",
    "CWE-416": "Use after free: software accesses memory after it has been released.",
    "CWE-502": "Unsafe deserialization: processing untrusted serialized data can cause unintended behavior.",
    "CWE-787": "Out-of-bounds write: software writes outside an intended memory boundary.",
    "CWE-862": "Missing authorization: access to an action or resource is not checked.",
}


def clean(value, limit=800):
    return plain_text(str(value or ""))[:limit]


def names(values, fold=False):
    result = {}
    for value in values:
        value = clean(value, 350)
        if value.casefold() in {"", "*", "-", "n/a", "unknown"}: continue
        key = value.casefold() if fold else value
        if key not in result or (fold and result[key].islower() and not value.islower()): result[key] = value
    return list(result.values())


def cpe_parts(value):
    fields, field, escaped = [], [], False
    for char in str(value):
        if escaped:
            field.append(char); escaped = False
        elif char == "\\": escaped = True
        elif char == ":": fields.append("".join(field)); field = []
        else: field.append(char)
    fields.append("".join(field))
    return fields if len(fields) >= 13 and fields[:2] == ["cpe", "2.3"] else []


def cna_version(value):
    start = clean(value.get("version"), 180)
    end = clean(value.get("lessThan") or value.get("lessThanOrEqual"), 180)
    if end and end != "*":
        upper = "<" if value.get("lessThan") else "≤"
        label = f"≥ {start}, {upper} {end}" if start not in {"", "*", "-"} else f"{upper} {end}"
    elif start in {"", "*", "-"}:
        label = "Version range not specified"
    else:
        label = start + (" and later (no upper bound supplied)" if end == "*" else "")
    changes = [f"{clean(item.get('at'), 150)} → {clean(item.get('status'), 80)}" for item in value.get("changes", [])[:30]]
    notes = []
    if value.get("versionType"): notes.append("Version scheme: " + clean(value["versionType"], 60))
    if changes: notes.append("Status changes within this range: " + "; ".join(changes))
    return label, notes


def role(status):
    lowered = str(status).casefold().strip()
    if lowered in {"affected", "fix deferred", "will not fix"}: return "affected"
    if lowered in {"unaffected", "not affected", "fixed", "resolved"}: return "unaffected"
    return "unknown"


def row(name, *, kind="Product / component", version="Version range not specified", status="Unknown", platforms=(), ecosystem="", package="", fixed="", notes=(), authority="", role_value=None):
    return dict(name=clean(name, 350), kind=kind, version=clean(version, 1000), status=clean(status, 150),
                role=role_value or role(status), platforms=names(platforms), ecosystem=clean(ecosystem, 100),
                package=clean(package, 350), fixed=clean(fixed, 250), notes=[clean(item, 1800) for item in notes if item], authority=clean(authority, 200))


def cna_components(affected, authority=""):
    rows = []
    for item in affected[:MAX_ROWS]:
        name = product_label(item.get("vendor", ""), item.get("product") or item.get("packageName", ""))
        if not name: continue
        bindings = [cpe_parts(value) for value in item.get("cpes", [])[:100]]
        kinds = list(dict.fromkeys(KINDS[parts[2]] for parts in bindings if parts and parts[2] in KINDS))
        kind = kinds[0] if len(kinds) == 1 else "Product / component"
        package = item.get("packageName", "")
        if package: kind = "Software package"
        platforms = names([*item.get("platforms", []), *(parts[10] for parts in bindings if parts)])
        notes = []
        if item.get("defaultStatus"): notes.append("Default status outside listed ranges: " + clean(item["defaultStatus"], 80))
        modules = names(item.get("modules", []))
        if modules: notes.append("Modules: " + ", ".join(modules[:12]))
        files = names(item.get("programFiles", []))
        if files: notes.append("Files: " + ", ".join(files[:12]))
        for version in item.get("versions", [])[:MAX_ROWS] or [dict(status=item.get("defaultStatus", "unknown"))]:
            label, version_notes = cna_version(version)
            rows.append(row(name, kind=kind, version=label, status=version.get("status", "unknown"), platforms=platforms,
                            package=package, notes=[*notes, *version_notes], authority=authority))
            if len(rows) >= MAX_ROWS: return rows
    return rows


def weak_items(values):
    result = {}
    for value in values:
        text = clean(value, 700)
        for identifier in re.findall(r"CWE-\d+", text, re.I):
            key = identifier.upper()
            description = re.sub(r"^(?:" + re.escape(identifier) + r"[\s:·-]*)+", "", text, flags=re.I)
            result.setdefault(key, dict(id=key, description=description))
    return list(result.values())[:30]


def nvd_details(cve):
    rows = []
    for authority in cve.get("affected", []):
        rows.extend(cna_components(authority.get("affectedData", []), authority.get("source", "")))
    configuration_rows = []
    def visit(node, conditions=(), negated=False):
        if isinstance(node, list):
            for child in node: visit(child, conditions, negated)
        elif isinstance(node, dict):
            # A negated applicability node must never become a positive affected row.
            negated = negated or bool(node.get("negate"))
            combined = conditions + ((node.get("operator", ""),) if node.get("operator") else ())
            for match in node.get("cpeMatch", []):
                if len(configuration_rows) >= MAX_ROWS: break
                parts = cpe_parts(match.get("criteria", ""))
                if not parts: continue
                name = product_label(parts[3], parts[4])
                if not name: continue
                bounds = []
                for field, operator in [("versionStartIncluding", "≥"), ("versionStartExcluding", ">"), ("versionEndIncluding", "≤"), ("versionEndExcluding", "<")]:
                    if match.get(field): bounds.append(operator + " " + clean(match[field], 180))
                version = ", ".join(bounds) or (clean(parts[5], 180) if parts[5] not in {"*", "-"} else "Version range not specified")
                status = "Excluded / negated condition" if negated else "Affected" if match.get("vulnerable") is True else "Configuration context only"
                notes = ["NVD applicability rule: " + " / ".join(combined)] if combined else []
                if "AND" in combined: notes.append("Part of a combined configuration rule; review the full NVD record for required combinations.")
                configuration_rows.append(row(name, kind=KINDS.get(parts[2], "Product / component"), version=version, status=status,
                                              platforms=[parts[10]], notes=notes, role_value="affected" if match.get("vulnerable") is True and not negated else "context"))
            visit(node.get("nodes", []), combined, negated)
            visit(node.get("children", []), combined, negated)
    visit(cve.get("configurations", []))
    weaknesses = weak_items(item.get("value", "") for group in cve.get("weaknesses", []) for item in group.get("description", []))
    notes = ["NVD component results are capped; review the source record for the full configuration."] if len(rows) + len(configuration_rows) >= MAX_ROWS else []
    return dict(components=[*configuration_rows, *rows][:MAX_ROWS], weaknesses=weaknesses, remedies=[], notes=notes)


def registry_details(record):
    components, weaknesses, remedies = [], [], []
    cna = record.get("containers", {}).get("cna", {})
    for container in [cna, *record.get("containers", {}).get("adp", [])]:
        authority = container.get("providerMetadata", {}).get("shortName", "CNA")
        components.extend(cna_components(container.get("affected", []), authority))
        for problem in container.get("problemTypes", []):
            for item in problem.get("descriptions", []): weaknesses.extend(weak_items([item.get("cweId", "") + " " + item.get("description", "")]))
        for key, label in [("solutions", "Vendor solution"), ("workarounds", "Vendor workaround")]:
            for item in container.get(key, [])[:10]:
                if item.get("lang", "").startswith("en"):
                    remedies.append(dict(label=label, text=clean(item.get("value"), 3000), authority=authority))
    return dict(components=components[:MAX_ROWS], weaknesses=weaknesses[:30], remedies=remedies[:15],
                notes=["CVE publisher component results are capped; review the full source record."] if len(components) >= MAX_ROWS else [])


def github_details(advisories, cve):
    components, weaknesses, refs, headlines = [], [], [], []
    for advisory in advisories:
        identifiers = {item.get("value", "").upper() for item in advisory.get("identifiers", []) if item.get("type") == "CVE"}
        if (advisory.get("cve_id") or "").upper() != cve and cve not in identifiers: continue
        refs.append(advisory.get("html_url", ""))
        if advisory.get("withdrawn_at"): continue
        if advisory.get("summary"): headlines.append(clean(advisory["summary"], 500))
        for package in advisory.get("vulnerabilities", [])[:MAX_ROWS]:
            identity = package.get("package", {})
            if not identity.get("name"): continue
            patched = package.get("first_patched_version")
            if isinstance(patched, dict): patched = patched.get("identifier") or patched.get("version")
            components.append(row(identity["name"], kind="Software package", package=identity["name"],
                                  ecosystem=identity.get("ecosystem", ""), version=package.get("vulnerable_version_range") or "Version range not specified",
                                  status="Affected", fixed=patched or "", authority=advisory.get("ghsa_id", "GitHub")))
        weaknesses.extend(weak_items(item.get("cwe_id", "") + " " + item.get("name", "") for item in advisory.get("cwes", [])))
    return dict(components=components[:MAX_ROWS], weaknesses=weaknesses[:30], remedies=[],
                notes=["GitHub package results are capped; review the full advisory."] if len(components) >= MAX_ROWS or len(advisories) == 100 else []), refs, headlines


def redhat_details(record):
    rows = []
    for item in record.get("package_state", [])[:MAX_ROWS]:
        package = clean(item.get("package_name"), 350)
        if not package: continue
        rows.append(row(package, kind="Distribution package", package=package, ecosystem="RPM", platforms=[item.get("product_name", "")],
                        status=item.get("fix_state") or "Unknown", notes=["Release-specific vendor status; upstream version comparison alone may not account for backports."]))
    for item in record.get("affected_release", [])[:MAX_ROWS]:
        package = clean(item.get("package"), 350)
        if not package: continue
        rows.append(row(package, kind="Distribution package", ecosystem="RPM", status="Advisory published", platforms=[item.get("product_name", "")],
                        notes=["Published advisory package build: " + package, "Advisory: " + clean(item.get("advisory"), 100)]))
    return dict(components=rows[:MAX_ROWS], weaknesses=weak_items([record.get("cwe", "")]), remedies=[],
                notes=["Red Hat package results are capped; review the full source record."] if len(rows) >= MAX_ROWS else [])


class PackageTables(HTMLParser):
    """Expand publisher rowspans so package/release associations stay intact."""
    def __init__(self):
        super().__init__()
        self.tables, self.table, self.cells, self.cell = [], None, None, None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "table": self.table = []
        elif tag == "tr" and self.table is not None: self.cells = []
        elif tag in {"th", "td"} and self.cells is not None:
            try:
                spans = [min(500, max(1, int(attrs.get(key, 1)))) for key in ["rowspan", "colspan"]]
            except ValueError: spans = [1, 1]
            self.cell = dict(text="", rowspan=spans[0], colspan=min(spans[1], 12))

    def handle_data(self, data):
        if self.cell is not None and len(self.cell["text"]) < 2000: self.cell["text"] += " " + data[:2000]

    def handle_endtag(self, tag):
        if tag in {"td", "th"} and self.cell is not None:
            if self.cells is not None: self.cells.append(self.cell)
            self.cell = None
        elif tag == "tr" and self.cells is not None:
            if self.table is not None and len(self.table) < 600: self.table.append(self.cells)
            self.cells = None
        elif tag == "table" and self.table is not None:
            if len(self.tables) < 30: self.tables.append(self.table)
            self.table = None


def expanded_table(table):
    pending, result = {}, []
    for cells in table:
        values = {}
        for col, (value, remaining) in list(pending.items()):
            values[col] = value
            if remaining <= 1: pending.pop(col)
            else: pending[col] = (value, remaining - 1)
        col = 0
        for cell in cells:
            while col in values: col += 1
            for offset in range(cell["colspan"]):
                values[col + offset] = clean(cell["text"], 1000)
                if cell["rowspan"] > 1: pending[col + offset] = (values[col + offset], cell["rowspan"] - 1)
            col += cell["colspan"]
        result.append([values.get(index, "") for index in range(min(12, max(values, default=-1) + 1))])
    return result


def distro_page_details(body, key):
    parser = PackageTables()
    parser.feed(body.decode("utf-8", errors="replace"))
    rows = []
    for table in parser.tables:
        grid = expanded_table(table)
        if not grid: continue
        headings = [value.casefold() for value in grid[0]]
        ubuntu = key == "ubuntu" and headings == ["package", "ubuntu release", "status"]
        debian = key == "debian" and headings == ["source package", "release", "version", "status"]
        fixed_table = key == "debian" and headings[:4] == ["package", "type", "release", "fixed version"]
        if not (ubuntu or debian or fixed_table): continue
        previous_package = ""
        for cells in grid[1:]:
            if len(cells) < (3 if ubuntu else 4): continue
            package = re.sub(r"\s*\(\s*PTS\s*\)", "", cells[0]).strip() or previous_package
            if not re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", package): continue
            previous_package = package
            version, fixed, role_value = "Release-specific status; version range not supplied", "", "unknown"
            if fixed_table:
                release, value = cells[2], cells[3]
                if value.startswith("("):
                    status = value.strip("()")
                    role_value = "unaffected" if status.casefold() == "not affected" else "unknown"
                elif value and value not in {"-", "undetermined", "unfixed"}:
                    fixed, status = value, "Fixed version published"
                else: status = value or "Unknown"
            else:
                release, status = cells[1], cells[2] if ubuntu else cells[3]
                if debian: version = cells[2] + " (release package version)"
                lowered = status.casefold()
                if lowered.startswith(("fixed", "not affected", "does not exist")): role_value = "unaffected"
                elif lowered.startswith(("vulnerable", "affected")): role_value = "affected"
                match = re.match(r"fixed in\s+([^\s,;]+)", status, re.I)
                if match: fixed = match[1]
            rows.append(row(package, kind="Distribution package", package=package, ecosystem="Debian / APT", version=version,
                            platforms=[("Ubuntu · " if ubuntu else "Debian · ") + release], status=status, fixed=fixed,
                            role_value=role_value, notes=["Publisher release status; distro backports can differ from upstream package ranges."]))
            if len(rows) >= MAX_ROWS:
                return dict(components=rows, notes=["Distribution package results are capped; review the full vendor page."])
    return dict(components=rows)


def explain_vector(rating):
    vector = rating.get("vector", "")
    if not re.match(r"^CVSS:(3\.[01]|4\.0)/", vector): return None
    values = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    conditions = []
    for key, label, mapping in [
        ("AV", "Attack access", {"N": "Network", "A": "Adjacent network", "L": "Local access", "P": "Physical access"}),
        ("PR", "Privileges required", {"N": "None", "L": "Low", "H": "High"}),
        ("UI", "User interaction", {"N": "Not required", "R": "Required", "P": "Passive", "A": "Active"}),
        ("AC", "Attack complexity", {"L": "Low", "H": "High"}),
        ("AT", "Additional attack conditions", {"N": "None rated", "P": "Required; see advisory"}),
    ]:
        if values.get(key) in mapping: conditions.append(dict(label=label, value=mapping[values[key]]))
    impacts = []
    version4 = vector.startswith("CVSS:4.0/")
    for key, label, effect in [("C", "Confidentiality", "Information disclosure"), ("I", "Integrity", "Modification of data or system behavior"), ("A", "Availability", "Service disruption")]:
        for prefix, system in ([("V", "Vulnerable system"), ("S", "Subsequent systems")] if version4 else [("", "Vulnerable system")]):
            value = values.get(prefix + key)
            levels = {"H": "High", "L": "Low", "N": "None rated"}
            if value in levels: impacts.append(dict(label=label, level=levels[value], effect=effect, system=system))
    if not impacts: return None
    return dict(conditions=conditions, impacts=impacts, source=rating.get("source"), authority=rating.get("authority"),
                vector=vector, stale=rating.get("stale", False))


def build_insights(sources, ratings, status):
    empty = dict(headline="", operatingSystems=[], platforms=[], dependencies=[], components=[], weaknesses=[], remedies=[], cvss=None, notes=[])
    if str(status).upper() in {"REJECTED", "REJECT"}:
        return dict(empty, notes=["The CVE record is rejected. Review the assigning authority's reason before using historical applicability data."])
    rows, weaknesses, remedies, notes = {}, {}, [], []
    headline = next((dict(text=source["title"], source=source["name"], url=source["url"], stale=source["state"] == "stale")
                     for key in ["registry", "github", "nvd"] for source in sources
                     if source["key"] == key and source.get("title") and not re.fullmatch(r"CVE-\d{4}-\d{4,19}", source["title"], re.I)), None)
    for source in sources:
        details = source.get("details", {})
        evidence = dict(name=source["name"], url=source["url"], fetchedAt=source.get("fetchedAt"), stale=source["state"] == "stale")
        for component in details.get("components", []):
            fingerprint = json.dumps(component, sort_keys=True)
            if fingerprint not in rows: rows[fingerprint] = dict(component, sources=[])
            if evidence not in rows[fingerprint]["sources"]: rows[fingerprint]["sources"].append(evidence)
        for weakness in details.get("weaknesses", []):
            entry = weaknesses.setdefault(weakness["id"], dict(weakness, explanation=WEAKNESSES.get(weakness["id"], ""), sources=[]))
            if not entry.get("description") and weakness.get("description"): entry["description"] = weakness["description"]
            if evidence not in entry["sources"]: entry["sources"].append(evidence)
        remedies.extend(dict(item, source=evidence) for item in details.get("remedies", []))
        notes.extend(source["name"] + ": " + note for note in details.get("notes", []))
    kinds = {"Software package": 0, "Distribution package": 0, "Product / component": 1, "Operating system / firmware": 2, "Application / component": 3, "Hardware / appliance": 4}
    components = sorted(rows.values(), key=lambda item: (item["role"] != "affected", kinds.get(item["kind"], 5), item["name"].casefold()))
    affected = [item for item in components if item["role"] == "affected"]
    systems = names((item["name"] for item in affected if item["kind"] == "Operating system / firmware"), fold=True)
    platforms = names((platform for item in components if item["role"] != "context" for platform in item["platforms"]), fold=True)
    dependencies = names((item["ecosystem"] + " · " if item["ecosystem"] else "") + item["package"] for item in affected if item["package"])
    selected = next((explained for metric in sorted(ratings, key=lambda item: (item.get("stale", False), item.get("type") != "Primary", item.get("source") != "NVD")) if (explained := explain_vector(metric))), None)
    if len(components) > MAX_ROWS: notes.append("The combined component list is capped; use the source records for complete applicability.")
    return dict(headline=headline, operatingSystems=systems, platforms=platforms, dependencies=dependencies,
                components=components[:MAX_ROWS], weaknesses=list(weaknesses.values()), remedies=remedies[:15], cvss=selected, notes=names(notes))
