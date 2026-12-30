"use strict";

// Shared source of truth for tool destinations, descriptions, and categories.
window.SECOPS_CATALOG = Object.freeze({
  "categories": [
    {
      "id": "inventory",
      "name": "Assets & infrastructure",
      "description": "Asset registers, endpoint administration, and network documentation."
    },
    {
      "id": "threat-intelligence",
      "name": "Threat intelligence",
      "description": "Investigate threat activity, adversary behavior, and public intelligence.",
      "page": "/threat-intelligence.html",
      "workspaceDescription": "Monitor global threat reporting, research APT and threat group TTPs, and open investigation tools, ransomware resources, and defense references."
    },
    {
      "id": "vulnerability-management",
      "name": "Vulnerability management",
      "description": "Research vulnerabilities, assess exposure, and coordinate remediation."
    },
    {
      "id": "osint",
      "name": "OSINT & public research",
      "description": "Research public names, usernames, organisations, domains, and network indicators."
    },
    {
      "id": "security-operations",
      "name": "Security operations",
      "description": "Monitor security events, manage network controls, and handle service requests."
    },
    {
      "id": "identity-access-management",
      "name": "Identity & access",
      "description": "Administer identities, review privileges, and analyze identity attack paths."
    },
    {
      "id": "governance",
      "name": "Governance & assurance",
      "description": "Manage security governance, risk, and maturity assessments."
    },
    {
      "id": "cloud-drive",
      "name": "Files & resources",
      "description": "Access shared files, encrypted storage, and local project resources."
    }
  ],
  "tools": [
    {
      "id": "meercata-honeypot",
      "name": "Meercata v2.00 · Honeypot project",
      "category": "security-operations",
      "access": "SEC//OPS",
      "description": "Planned integration workspace for Meercata sensor detections, collection health and future honeypot telemetry. Not connected.",
      "url": "/honeypot.html",
      "monogram": "MC"
    },
    {
      "id": "virustotal-reports",
      "name": "VirusTotal indicator lookup",
      "category": "threat-intelligence",
      "access": "SEC//OPS",
      "description": "Review VirusTotal reports for public URLs, domains, IP addresses and file hashes, with engine observations and analysis dates.",
      "url": "/threat-intelligence.html#indicator-lookup",
      "monogram": "VT"
    },
    {
      "id": "bec-analysis",
      "name": "BEC analysis",
      "category": "security-operations",
      "access": "SEC//OPS",
      "description": "Review suspicious email headers, sender and payment signals, and optional HIBP breach context in focused popups.",
      "url": "/bec-analysis.html",
      "monogram": "BE"
    },
    {
      "id": "osint-workspace",
      "name": "OSINT workspace",
      "category": "osint",
      "access": "SEC//OPS",
      "description": "Look up public name and username candidates, select search platforms, inspect DNS and network context, and keep a source notebook.",
      "url": "/osint.html",
      "monogram": "OS"
    },
    {
      "id": "suts-inventory",
      "name": "SUTS Inventory",
      "category": "inventory",
      "access": "Workspace",
      "description": "Review the security asset inventory and visibility register.",
      "url": "https://suts-inventory.invalid/",
      "monogram": "SI"
    },
    {
      "id": "vlan-allocation",
      "name": "VLAN Allocation",
      "category": "inventory",
      "access": "Workspace",
      "description": "Reference documented network segmentation.",
      "url": "https://vlan-allocation.invalid/",
      "monogram": "VA"
    },
    {
      "id": "entra",
      "name": "Microsoft Intune",
      "category": "inventory",
      "access": "Cloud",
      "description": "Manage devices, endpoint policies, and application deployment.",
      "url": "https://intune.microsoft.com/#home",
      "monogram": "EN"
    },
    {
      "id": "spiderfoot-cti",
      "name": "SpiderFoot CTI",
      "category": "threat-intelligence",
      "access": "Internal",
      "description": "Start a structured intelligence scan.",
      "url": "https://spiderfoot-cti.invalid/",
      "monogram": "SF"
    },
    {
      "id": "threat-map-greynoise",
      "name": "GreyNoise Threat Map",
      "category": "threat-intelligence",
      "access": "Public",
      "description": "Explore real-time global scanning activity.",
      "url": "https://threat-map.greynoise.io/",
      "monogram": "GN"
    },
    {
      "id": "ransomware-live",
      "name": "Ransomware.live",
      "category": "threat-intelligence",
      "access": "Public",
      "description": "Track ransomware groups, victims, and leak activity.",
      "url": "https://www.ransomware.live/",
      "monogram": "RW"
    },
    {
      "id": "darkweb-resource",
      "name": "Dark Web Intelligence Index",
      "category": "threat-intelligence",
      "access": "Public",
      "description": "Reference indexed ransomware groups and dark web intelligence resources.",
      "url": "https://darkweb-resource.invalid/",
      "monogram": "DW"
    },
    {
      "id": "mitre-attack",
      "name": "MITRE ATT&CK",
      "category": "threat-intelligence",
      "access": "Public",
      "description": "Explore adversary behavior across the ATT&CK knowledge base.",
      "url": "https://attack.mitre.org/",
      "monogram": "AT"
    },
    {
      "id": "mitre-d3fend",
      "name": "MITRE D3FEND",
      "category": "threat-intelligence",
      "access": "Public",
      "description": "Map defensive techniques and countermeasures to observed threats.",
      "url": "https://d3fend.mitre.org/",
      "monogram": "DF"
    },
    {
      "id": "vulnerability-intelligence",
      "name": "Vulnerability Intelligence",
      "category": "vulnerability-management",
      "access": "SEC//OPS",
      "description": "Look up CVEs, review affected platforms and packages, compare OS builds, and find published fixes.",
      "url": "/vulnerability-intelligence.html",
      "monogram": "VI"
    },
    {
      "id": "monthly-intelligence",
      "name": "Monthly Vulnerability Intelligence",
      "category": "vulnerability-management",
      "access": "SEC//OPS",
      "description": "Monitor monthly CISA KEV additions, critical CVEs, vendor advisories, and security news by product.",
      "url": "/monthly-intelligence.html",
      "monogram": "MI"
    },
    {
      "id": "patchmon",
      "name": "PatchMon",
      "category": "vulnerability-management",
      "access": "Internal",
      "description": "Track managed systems, patch posture, and remediation progress.",
      "url": "https://patchmon.invalid/",
      "monogram": "PM"
    },
    {
      "id": "patchlens",
      "name": "PatchLens",
      "category": "vulnerability-management",
      "access": "Public",
      "description": "Review Microsoft patch releases, affected products, and vulnerability details.",
      "url": "https://www.patchlens.io/",
      "monogram": "PL"
    },
    {
      "id": "nvd",
      "name": "National Vulnerability Database",
      "category": "vulnerability-management",
      "access": "Public",
      "description": "Search published CVE records, severity scores, and technical references.",
      "url": "https://nvd.nist.gov/vuln/search",
      "monogram": "NV"
    },
    {
      "id": "msrc",
      "name": "Microsoft Security Response Center",
      "category": "vulnerability-management",
      "access": "Public",
      "description": "Find Microsoft security updates, affected products, and remediation guidance.",
      "url": "https://msrc.microsoft.com/update-guide",
      "monogram": "MS"
    },
    {
      "id": "suts-snyk",
      "name": "Snyk",
      "category": "vulnerability-management",
      "access": "Cloud",
      "description": "Review application security findings in the configured project.",
      "url": "https://app.snyk.io/",
      "monogram": "SK"
    },
    {
      "id": "manageengine",
      "name": "ManageEngine",
      "category": "vulnerability-management",
      "access": "Internal",
      "description": "Manage endpoint agents, exposure, and remediation operations.",
      "url": "https://manageengine.invalid/",
      "monogram": "ME"
    },
    {
      "id": "wazuh",
      "name": "Wazuh",
      "category": "security-operations",
      "access": "Internal",
      "description": "Review security events and endpoint telemetry.",
      "url": "https://wazuh.invalid/",
      "monogram": "WZ"
    },
    {
      "id": "trendmicro-crem",
      "name": "Trend Micro CREM",
      "category": "vulnerability-management",
      "access": "Cloud",
      "description": "Review cyber risk exposure and prioritize remediation.",
      "url": "https://signin.v1.trendmicro.com/",
      "monogram": "TM"
    },
    {
      "id": "services-desk",
      "name": "Service Desk",
      "category": "security-operations",
      "access": "Workspace",
      "description": "Manage service requests and coordinate operational follow-up.",
      "url": "https://services-desk.invalid/",
      "monogram": "SD"
    },
    {
      "id": "fortigate-401f",
      "name": "FortiGate 401F",
      "category": "security-operations",
      "access": "Internal",
      "description": "Administer firewall policies, network security, and gateway operations.",
      "url": "https://fortigate-401f.invalid/",
      "monogram": "FG"
    },
    {
      "id": "bloodhound-ce",
      "name": "BloodHound CE",
      "category": "identity-access-management",
      "access": "Internal",
      "description": "Explore identity relationships, privilege, and attack paths.",
      "url": "https://bloodhound-ce.invalid/",
      "monogram": "BH"
    },
    {
      "id": "rbac-map",
      "name": "RBAC Map",
      "category": "identity-access-management",
      "access": "Public",
      "description": "Reference Microsoft Entra role permissions and privileged access.",
      "url": "https://rbacmap.com/roles/entra-global-admin/",
      "monogram": "RM"
    },
    {
      "id": "entra-id",
      "name": "Microsoft Entra ID",
      "category": "identity-access-management",
      "access": "Cloud",
      "description": "Manage identities, applications, access policies, and tenant security.",
      "url": "https://entra.microsoft.com/#home",
      "monogram": "EI"
    },
    {
      "id": "ciso-assistant",
      "name": "CISO Assistant",
      "category": "governance",
      "access": "Internal",
      "description": "Review governance, risk, compliance, and security assurance.",
      "url": "https://ciso-assistant.invalid/",
      "monogram": "CA"
    },
    {
      "id": "web-application-security",
      "name": "Web Application Register",
      "category": "inventory",
      "access": "Workspace",
      "description": "Access the web application inventory and supporting asset documentation.",
      "url": "https://web-application-security.invalid/",
      "monogram": "WA"
    },
    {
      "id": "nist-csf-maturity",
      "name": "NIST CSF 2.0 Maturity Tool",
      "category": "governance",
      "access": "Workspace",
      "description": "Review and maintain the NIST CSF 2.0 maturity assessment workbook.",
      "url": "https://nist-csf-maturity.invalid/",
      "monogram": "CS"
    },
    {
      "id": "google-drive",
      "name": "Google Drive",
      "category": "cloud-drive",
      "access": "Cloud",
      "description": "Open My Drive for approved files and collaborative resources.",
      "url": "https://drive.google.com/drive/my-drive",
      "monogram": "GD"
    },
    {
      "id": "proton-drive",
      "name": "Proton Drive",
      "category": "cloud-drive",
      "access": "Cloud",
      "description": "Open the designated encrypted folder in Proton Drive.",
      "url": "https://drive.proton.me/",
      "monogram": "PD"
    },
    {
      "id": "python-directories",
      "name": "Python Project Directory",
      "category": "cloud-drive",
      "access": "Internal",
      "description": "Browse the configured local Python project directory.",
      "url": "https://python-directories.invalid/",
      "monogram": "PY"
    }
  ]
});
