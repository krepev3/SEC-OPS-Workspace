# SEC//OPS

A portable security operations portal with local Blue and Red terminals and an
embedded Apache Guacamole workspace.

See the [SEC//OPS changelog](CHANGELOG.md) for milestones and Meercata compatibility.

## Configure a new checkout

This private source snapshot uses placeholder addresses ending in `.invalid`
for site-specific resources. Set the local URLs in Administrator maintenance.
Review the example hostnames, accounts, service paths and TLS settings before
deploying. The portal and Nginx templates use `secops.local`. Set
`--https-hostname` to the receiver's actual certificate name and adapt
the Nginx site and service unit to your deployment. The proxy helper checks
the exact example baseline. Merge the login guard manually for a customized site.
Keep the host's existing settings and secrets separate from the checkout.
The repository excludes login state, API credentials, sensor registrations,
event databases, certificates, assessments and backup archives.

See [portal login](PORTAL-LOGIN.md), [operations](OPERATIONS.md) and the
[Meercata receiver guide](HONEYPOT-MEERCATA.md) for deployment details.

## Portal structure

The portal has five main pages and a dedicated monthly intelligence page:

- **Overview** (`/`): live platform status plus the Blue Team, Red Team and Guacamole operator workspaces.
- **Tool directory** (`/tools.html`): a searchable catalogue grouped by function, with category and access filters.
- **Threat intelligence** (`/threat-intelligence.html`): a dedicated workspace for investigation tools, ransomware and dark web resources, and adversary and defense references.
- **OSINT** (`/osint.html`): public name, username, organisation, domain and IP lookups, selectable search applications, and a browser-local evidence notebook.
- **Vulnerability intelligence** (`/vulnerability-intelligence.html`): CVE lookup, impact and applicability, an optional OS/build comparison popup, and published remediation references.
- **Monthly intelligence** (`/monthly-intelligence.html`): monthly KEV additions, critical CVEs, vendor advisories, and related news, with product/month filters and entry popups.

The directory uses eight functional categories: Assets & infrastructure, Threat
intelligence, Vulnerability management, Security operations, Identity & access,
OSINT & public research, Governance & assurance, and Files & resources. The Vulnerability Intelligence
and Monthly Vulnerability Intelligence entries sit in Vulnerability management. Intune is labelled as endpoint management;
exposure management sits with vulnerability tools, and asset documentation sits
with inventory. The former Python directory footer link is now a directory resource.

`catalog.js` is the shared source for tool names, descriptions, categories, and
default destinations. `tools.js` renders the directory, Threat intelligence resources,
as read-only lists. `app.js`
provides common navigation, the Malaysia clock, and portal ZIP export;
`workspaces.js` owns terminal sessions and remote desktop controls. `portal.css`
provides the shared layout over the existing interactive feature styles.
Older console links to tool categories, terminals, or intelligence redirect to
the corresponding page. Portal pages require JavaScript for interactive content.

### Overview and operator workspaces

Overview contains platform status followed by **Terminal & remote workspaces**.
The former Work areas and Quick access sections are removed. Open the workspace
section, or select **Terminal workspaces** or **Remote desktop** in the page links,
to load the operator interface on demand. Visiting Overview alone does not open
terminal or gateway frames. Closing and reopening the section reuses its loaded
sessions. Blue/Red tabs, the four-session limit, disconnect controls and the
Guacamole configuration keep their existing behavior and browser storage key.

The sidebar no longer has a separate Workspaces item. Existing
`/workspaces.html`, `/workspaces.html#terminals`, and
`/workspaces.html#remote-access` links redirect to the relevant Overview section;
`/#terminals`, `/#terminal-workspaces-title`, and `/#remote-access` open the
embedded workspaces directly. The terminal status card links to the same page
section. Workspace code loads once, after the section is opened.

### Shared headline and topic search

**Threat intelligence** and **Vulnerability intelligence** both provide
**Headline & topic search**. Search a nickname such as PHP2Shell or Log4Shell, a
headline, product, campaign name, or CVE. Results open in a shared popup and
consolidate public headlines, related CVE records, CISA KEV status and vendor
advisories. Filters separate news, CVEs, KEV matches and vendor advisories;
results paginate six at a time. Red accents mark collected KEV mentions or
publisher-critical scores/severity. Each record includes original source links
and a match reason. On Vulnerability intelligence, a CVE link opens the existing
CVE lookup popup directly; the Threat page links to that lookup workspace.

Search covers collected public news, cached monthly NVD/advisory archives and
the collected KEV catalogue, plus on-demand Google News RSS keyword results,
NVD keyword search and exact CVE Program/CNA records. Google News links remain
labelled as aggregator links; article bodies are not crawled. Duplicate URLs and
same-day publisher headlines are merged, preserving source links. A matching
source supplies seed CVE IDs; other records are joined only through those IDs.
Additional CVEs in a joined multi-CVE advisory do not expand the search topic.
A co-mention does not establish exploitation attribution or deployment impact.

The popup displays collection dates, source failures, cached results, partial
progress and coverage limits. External collection is capped at 100 headlines,
30 NVD keyword records and six exact-CVE enrichments. The consolidated view
returns at most 120 news records, 120 advisories and 100 CVE identifiers, and
marks the search's available/returned scope. Undocumented identifiers may appear
as source mentions pending authoritative lookup; missing severity remains unknown.

`headline_search.py` uses up to two background topic workers, the shared NVD
request limiter, an index refreshed every minute and a 32-topic in-memory cache.
Queries/results are not written to a separate search-history file; restarting
the service clears the topic cache. Source queries refresh after 15 minutes when
searched, with at least 60 seconds between attempts for the same normalized query.
`POST /api/intelligence-search` accepts `query` and an optional boolean `refresh`,
requires same-origin JSON and `X-SECOPS-Action: intelligence-search`, and returns
immediately while external results are collected. The browser polls while its
popup is open and collection is pending. Only fixed public source destinations
are fetched. Existing intelligence feeds and the CVE lookup retain their behavior.

### Honeypot project · Meercata v2.00 receiver

**Administrator maintenance → Meercata API management** manages registered sensor
credentials and delivery status. Use **Add sensor** to test and activate a
Meercata API key, or generate a key here for manual installation. Administrators
can reveal saved keys, set hostnames, rotate keys or revoke access. The list
masks keys. Legacy keys become viewable after an accepted delivery or verified
import. **Delete sensor** requires the exact sensor ID and removes the
registration and key. The sensor dropdowns list current registrations.
**All sensors** includes saved alerts from removed sensors.
See [Meercata API management](HONEYPOT-MEERCATA.md#administrator-api-management).

Open **Honeypot project** from the main navigator. The workspace now reads accepted
Meercata IDS alerts and health transitions from a durable receiver. Event history
uses compact log rows that expand on click, with sensor, event-type and priority
filters, pagination and raw event details. Open rows stay expanded during polling.
Administrator sign-in is required to view sensor addresses and records.

The **Priority activity heatmap** shows P1 in red, P2 in amber and P3 in blue,
using the full retained IDS history and original detection times in MYT. Choose
24 hourly, 7 daily or 30 daily buckets and filter by sensor. Cards and cells open
supporting alerts in a popup with separate detection/arrival times and pagination.
The current bucket is partial. Missing access/configuration is shown as unknown;
zero stored alerts does not establish continuous sensor coverage. Visible pages
refresh every 15 seconds. The chart retains the receiver's existing administrator
authorization and does not change Meercata configuration or ingest behavior.

The sensor posts authenticated HTTPS envelopes to `/api/honeypot/meercata/events`.
Per-sensor credentials, strict schemas, event-ID deduplication and FULL-synchronous
SQLite commits protect collection. Storage is private outside the web root and
project exports. Alerts do not imply healthy capture: the page labels the latest
reported health separately. Dedicated decoy interaction sources remain a future
integration. No sample counts or simulated traffic are used in the live view.

See [Honeypot receiver operations](HONEYPOT-MEERCATA.md) for limits, dependencies,
private state and activation. Installing portal source alone does not configure
Meercata; the reviewed root deployment separately provisions credentials, connects
the existing forwarding worker and checks a real scheduled alert and receipt.

### VirusTotal indicator lookup

**Threat intelligence → Indicator lookup** is the primary home for VirusTotal. It has a dedicated workspace navigation anchor and tool-directory entry, plus shortcuts from BEC analysis and OSINT research applications. Results open in a native modal popup on the Threat intelligence page. The sidebar remains organized around the existing workspaces.

Select **URL**, **Domain**, **Public IP address**, or **File hash** (MD5/SHA-1/SHA-256), enter one public indicator and select **Look up indicator**. The popup shows the provider’s malicious/suspicious/harmless/undetected counts, last analysis date, retrieval date, community reputation, tags/categories and individual engine observations. Malicious/suspicious findings are highlighted, with paginated engine details and optional JSON report download. Missing statistics are unknown, not zero; missing reports, denied access, missing configuration and rate limits are separate states. A report or zero detections does not establish safety.

Configure a **64-character hexadecimal VirusTotal API key** in **Administrator maintenance → Integrations → VirusTotal**. Save/replace/remove follow the same protected server-side credential handling as Shodan and HIBP. Saving does not contact the provider. **Test connection** reads the known empty-file SHA-256 report (one provider request unless cached); it does not upload a file, validate licence terms or report remaining quota. Existing Shodan/HIBP entries are preserved independently.

Use a key licensed for your workflow. VirusTotal’s public API restricts commercial products and business workflows that do not contribute new files. Its documented public limits are four requests/minute and 500/day. SEC//OPS conservatively spaces uncached requests by at least 16 seconds and honours provider quota errors/Retry-After. Provider account limits remain authoritative.

Lookup sends only the explicitly entered indicator to VirusTotal. The provider warns that queried indicators may be scanned, retained and shared with its community; avoid confidential URLs, personal data and access tokens. SEC//OPS performs only fixed HTTPS GET report requests, with an `x-apikey` header; it does not upload files, request rescans, download samples, visit target URLs or follow provider redirects. URL fragments are omitted before lookup, and response display/export omits URL paths/query values. API keys, raw provider bodies, cookies, HTML and contact fields are excluded from responses.

The bounded five-minute memory cache uses hashed indicator keys and is invalidated on key rotation/removal. Queries and reports are not written to disk or browser storage automatically. Current BEC email analysis and OSINT collection do not automatically submit extracted indicators to VirusTotal; their shortcuts open the lookup section for explicit entry. Existing VirusTotal browser-search links remain available in OSINT.

`GET /api/virustotal/status` returns configuration availability only. `POST /api/virustotal/lookup` accepts exactly `type` and `indicator`, requires same-origin JSON with `X-SECOPS-Action: virustotal-lookup`, and bounds input/provider response sizes. `/api/admin/integrations/virustotal` and `/test` remain administrator protected. Live authenticated provider access requires a user-supplied API key; fixture tests cover success, missing reports and provider failures.

References: [VirusTotal API v3](https://docs.virustotal.com/reference/overview), [API usage terms and limits](https://docs.virustotal.com/reference/public-vs-premium-api), [domain/IP query disclosure](https://docs.virustotal.com/reference/domain-info).

### BEC analysis

Open **BEC analysis** from the sidebar or **Tool directory → Security operations**. This dedicated page has two workflows; results open in native modal popups without navigating away:

- **Email analysis:** paste an original message or load an `.eml`/`.txt` file (up to 512 KiB). Optional expected-domain and receiving-gateway fields add comparison context. The server parses headers and supported text, identifies sender/reply-domain differences, simple domain resemblance, display-address discrepancies, payment-detail changes, value transfers, urgency, secrecy and credential-request phrases. High-priority signals appear red, with their matched evidence. SPF/DKIM/DMARC values are reported header claims, not independently verified authentication. A passing value does not exclude BEC.
- **Have I Been Pwned:** explicitly submit one email address to check publicly disclosable breach exposure. Its separate popup lists breach dates, data categories and provider verification flags. Historical exposure does not establish current mailbox compromise or determine the email assessment. Empty results, missing configuration, denied access and rate limits have distinct states. HIBP excludes sensitive and retired breaches from this public email API.

Messages are processed on the SEC//OPS server without disk persistence or external submission. No destination links are visited, remote images rendered, attachments executed, or attachment contents scanned. Link indicators are defanged hostnames with paths/queries omitted. English phrase rules and bounded MIME/text processing can miss signals; missing evidence and truncation are shown. Reports can be explicitly downloaded as JSON and omit the original raw message. No analysis or breach result is saved to browser storage automatically.

In **Administrator maintenance → Integrations → Have I Been Pwned**, save a **32-character hexadecimal HIBP subscription API key** and select **Test connection** to read its plan and request rate. Keys remain in the protected `.provider-secrets.json` file, are absent from browser responses/project exports, and can be replaced or removed. Existing Shodan credentials are preserved independently, including when upgrading an existing Shodan-only credential file. Saving a key and opening pages do not call HIBP. Real email searches require a supported API subscription; enter the key directly in Maintenance.

The backend uses a fixed HTTPS HIBP API, a server-side key header and identifying User-Agent, rejects redirects, caps responses at 2 MiB, limits provider concurrency, honours `Retry-After` and adapts request spacing from the subscription test. Repeated lookups use a five-minute bounded memory cache indexed by an address hash; lookup history is not written to disk. Only the explicitly submitted address is sent to HIBP. No bulk-domain, password or stealer-log enumeration is performed.

`POST /api/bec/analyze` accepts exactly `rawEmail`, `expectedDomain` and `gateway`; `POST /api/bec/breach-check` accepts exactly `email`. Both require same-origin JSON and their `X-SECOPS-Action` headers (`bec-analyze` / `hibp-lookup`). `GET /api/bec/status` returns configuration availability only. Key save/test endpoints remain administrator protected. The provider integration was verified against HIBP’s documented public test account; access with your subscription remains to be checked after configuration.

References: [HIBP API and subscription requirements](https://haveibeenpwned.com/API/v3), [FBI / IC3 BEC guidance](https://www.ic3.gov/CrimeInfo/BEC).

### OSINT workspace

Open **OSINT** from the sidebar, **Tool directory → OSINT & public
research**, or the Threat intelligence page. Select Person name, Username,
Organisation, Domain, or Public IP address, enter an identifier, and choose sources
under **Change applications & sources**. The recommended selection depends on the
lookup type. Nothing is queried until **Run public lookup** is selected.

Sources marked **Collect public results** use documented public APIs:

- [Wikipedia page search](https://www.mediawiki.org/wiki/API:REST_API/Reference): public reference candidates, using the English-language index.
- [Wikidata entity search](https://www.wikidata.org/wiki/Help:Data_access): entity labels, descriptions and reference links.
- [GitHub account search](https://docs.github.com/en/rest/search/search#search-users): public account candidates by name, or an exact username profile lookup. Unauthenticated provider rate limits apply.
- [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json): public A, AAAA and MX records, with EDNS client subnet disabled.
- [RIPEstat network info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info): announced prefix and ASN for a public IP address.
- [Shodan API](https://developer.shodan.io/api): optional indexed host, port, service, reported OS and CVE context for IP, domain and organisation lookups. Configure the key in **Administrator maintenance → Integrations → Shodan**, then explicitly select this source. Filtered searches may use query credits; see [Shodan intelligence](#shodan-intelligence) below.

Sources marked **Open search** prepare links for Google, Bing, DuckDuckGo,
LinkedIn, GitHub, Reddit, X, Facebook, Instagram, YouTube, TikTok, crt.sh, ICANN,
Wayback Machine, VirusTotal, or Shodan, as appropriate to the identifier. Social
searches use indexed site searches where a supported public search API is not
configured. These links open only when clicked; they are not scraped results,
and platform sign-in, indexing gaps and access limits can apply.

Reference results are interleaved by provider and paginated, and may include
related topics rather than people. Public matches are candidates, not verified identities or automatic connections
between accounts. Missing source results and unavailable/rate-limited providers
have separate states. The collector retains only short reference metadata and
public account links, not email/location fields, article bodies or private account
content. Infrastructure records do not establish ownership by a person.

**Save source** opens the evidence popup. Add context and an analyst review status
(unverified, corroborated, or dismissed), or add a source URL manually. Up to 100
observations persist in this browser profile's local storage on this portal
origin. JSON and Markdown report exports include source URLs, collection/saved
dates and analyst notes. They are not synchronized between devices and are not
included in the server's portal ZIP export. Browser storage failures are visible,
with an in-memory notebook still available for export. Clearing a lookup removes
its current view without removing explicitly saved notes.

`osint.py` serves the public source catalogue at `/api/osint/sources` and on-demand
lookup at `POST /api/osint/lookup`. POST requires same-origin JSON and
`X-SECOPS-Action: osint-lookup`; it accepts exactly `type`, `query`, and `sources`.
Queries stay out of the request URL and are not saved to a server query history
or disk cache. Only selected APIs receive the identifier. The backend uses fixed
HTTPS provider hosts, rejects redirects, limits each response to 2 MiB and each
socket timeout to six seconds, and permits three concurrent lookups. Inputs and
source compatibility are validated before network work; internal domains,
private IPs, URLs in place of identifiers, and arbitrary fetch destinations are
rejected. This is bounded API collection, not an arbitrary website crawler.

The research application cards link to
[Sherlock](https://github.com/sherlock-project/sherlock),
[Maigret](https://github.com/soxoj/maigret), and the configured SpiderFoot entry for
further investigation. The portal does not install or execute these toolkits.

### Threat intelligence workspace

Open **Threat intelligence** from the sidebar or
**Tool directory → Threat intelligence**. The page groups the existing six resources:

- **Investigation & internet activity**: SpiderFoot CTI and GreyNoise Threat Map.
- **Ransomware & dark web**: Ransomware.live and Dark Web Intelligence Index.
- **Adversary techniques & defenses**: MITRE ATT&CK and MITRE D3FEND.

The directory category lists its resources as read-only launch links and includes
a link to the Threat intelligence workspace. Searching by resource name or saved
address still finds the appropriate destination. The existing `/tools.html#threat-intelligence` category
link remains usable, and `/#threat-intelligence` opens the dedicated page.
Resource links use the existing catalogue IDs and shared saved URL settings.
Public resource lists open their configured tools or reference sites.
URL editing is available only in the administrator Maintenance workspace.

The **APT & threat activity** section monitors eight public feeds: CISA advisories,
Microsoft Threat Intelligence, Google Threat Intelligence, Unit 42, ESET
WeLiveSecurity, BleepingComputer, SecurityWeek, and The Hacker News. Reports can
be filtered by publication window (7/30/90/365 days), a matched group name,
mentioned region, mentioned technology, publisher, and free-text keywords. Each
report opens in a popup with source links, publication dates, CVE references,
technology and behavior keywords, explicitly mentioned ATT&CK IDs, and geographic
mentions. CVE links can open the existing lookup popup with the identifier filled
in. Red highlights identify reports mentioning CVEs present in the loaded CISA
KEV catalogue; a KEV match does not establish which actor used a vulnerability.

**APT & threat group profiles** uses the official
[MITRE ATT&CK STIX 2.1 Enterprise dataset](https://github.com/mitre-attack/attack-stix-data)
to supply documented group names and aliases, historical group-to-technique
relationships, tactics, procedure notes, referenced platforms, tools and malware,
and references. Revoked and deprecated objects and relationships are excluded.
Profiles open in a searchable popup; historical techniques are distinct from
recent reporting. Group-name matches and extracted feed keywords are leads for
source review, not verified attribution, victim locations, affected OS builds,
or proof of a particular actor-to-CVE relationship. A missing news match does not
mean a group is inactive. The collection does not cover every threat actor.

`threat_intel.py` uses the existing bounded background scheduler and atomic disk
cache. ATT&CK refreshes every 24 hours and public feeds every 15 minutes, with
five-minute background checks while the portal runs, even with no browser open.
The browser checks every minute (10 seconds during collection); manual refresh
uses the existing retry/rate limits. Successful cached profiles and reports remain
available when a source fails, and per-source status and collection dates show
coverage and freshness. New actor collections trigger another feed pass to update
name matches. Saved reports are retained for up to 365 days, capped at 1,200
records; initial history is limited to the items supplied by each feed. This is
global English-language public reporting, not complete worldwide surveillance.
Publication dates may differ from incident dates.

**Threat actor activity**, between the daily briefing and ransomware tracker,
adds an interactive pie chart with rolling 24-hour, 7-, 30-, 90-, and 365-day
windows. Choose public ransomware claim posts, actor–report name matches, or
actor matches in attempt-related reports. Hover/focus shows counts and shares;
selecting a slice or legend entry opens its supporting public observations in a
popup. The largest seven names have individual slices; the remainder are grouped
under Other observed names. An expandable, searchable table lists individual
counts and supports pagination. The chart reloads each minute while visible.

Only dated public observations contribute; catalogue presence or ONLINE status
does not establish activity. Reports may name multiple actors, so news shares
use actor–report matches, not unique article or incident totals. Matched ATT&CK
profile aliases are consolidated within a report; unresolved aliases can remain
separate. Catalogue-only ransomware name matches require attached actor context;
ordinary words such as payload and global require explicit group-naming context.
This conservative matching can miss names when a feed supplies little context.
Attempt-related reports contain explicit attempt wording in available
feed text, including background or negated wording. This topic flag does not
establish that an attempt happened. Actual attack-attempt totals remain unknown.
No internal detections or private-system connections are used. Older cached
reports without this flag remain unclassified until collected again; coverage
counts show that gap. Missing sources display unavailable rather than measured
zero, and source failures retain dated cached observations.

`actor_activity.py` aggregates the existing public caches without crawling new
destinations. The read-only `/api/threat-actor-activity?days=30&measure=claims`
endpoint accepts `claims`, `reports`, or `attempt_reports`, and windows of
1/7/30/90/365 days. Invalid parameters return HTTP 400 before source scheduling;
cross-site browser requests are rejected. Source checks follow the existing
15-minute collection schedule. Popup evidence shows up to 12 recent matching
observations per name; initial source history and existing retention caps apply.

The collector fetches only fixed feed and dataset URLs; it does not crawl articles
or run scans. Article bodies are not stored. It retains linked headlines and
extracted identifiers/facets from at most 300 items and 150,000 text characters per
feed item, up to 50 CVE IDs and 100 explicit technique IDs per report. Oversized
responses and XML entity/DOCTYPE declarations are rejected. The ATT&CK response
limit is 96 MiB, with a 60-second timeout; feeds use 12 MiB and 20 seconds.
Caches use `.intel-cache/threat-actors-v1.json` and `threat-news-v1.json`, following
the existing non-public, export-excluded cache rules. The read-only
`/api/threat-intelligence` endpoint returns the overview; `?actor=G0007` returns
a group profile, and `?refresh=1` requests a source refresh. Unknown or malformed
group IDs return HTTP 400; cross-site browser requests are rejected.

### Daily briefing and ransomware coverage

The **Daily threat briefing** and **Ransomware catalogue & claim tracker** appear
at the top of Threat intelligence. The briefing uses a rolling 24-hour window,
with its exact start/end and update time shown in MYT. It summarizes collected
reporting, public claim posts, groups with claim posts, CVE mentions, and loaded
KEV matches. A briefing is saved for each observed Malaysia calendar day, updated
as source data arrive, and retained for 90 days. Historical selections show their
recorded as-of windows; they are not backfilled, complete calendar-day incident
reports. History starts when this feature begins collecting, and continues even
with browsers closed while the SEC//OPS service is running.

The ransomware tracker keeps **group/extortion names** separate from **ransomware
family references**. It uses the public RansomLook group catalogue, the last 90
days of its public post metadata plus its latest-post feed, the MISP ransomware
galaxy, the deepdarkCTI curated ransomware reference, and the archived Ransomwatch
group catalogue. Exact case-insensitive names
are merged; different versions, variants, or unresolved aliases remain separate.
Catalogue counts are tracked names, not counts of independently verified active
gangs. The archived catalogue is labelled as historical reference throughout.
No public-source integration guarantees all ransomware gangs, attacks, affiliates,
private operations, or complete worldwide visibility.

Search groups/families by name or alias, filter current catalogue versus archive
entries, and view public claim posts by title, group, and discovery window. Group,
family, and claim details open in popups. Only public claim titles, group names,
discovery dates, and supplied country/sector values are retained. Operator claims
are not victim-confirmed breaches or incident dates. Missing geography, TTPs, or
exploit details remain unspecified. Private-marked posts, leak descriptions,
screenshots, magnets, payment details, and criminal site URLs are not retained.
The application contacts only the fixed public tracker/repository endpoints; it
does not crawl criminal sites or fetch leaked files.

Group names from the ransomware catalogue can also appear as clearly labelled
name matches in the existing news feed and group filter. Generic names such as
"play" require an explicit nearby group/ransomware phrase. These are review leads,
not independently verified attribution or proof of a group-to-CVE relationship.
Historical ATT&CK TTPs remain in the existing documented group profiles. Reference
links and news searches provide the available evidence without inventing TTPs for
catalogue entries that lack documentation.

`ransomware_intel.py` checks claim sources about every 15 minutes, group/family
references daily, and the archived catalogue weekly. Manual tracker refresh
rechecks claim sources with the existing retry/rate limits. Initial claim history
is limited by the source responses; retained metadata grow to at most 365 days or
12,000 posts. Claims shared between the recent and history APIs are deduplicated by
canonical group name, title, and discovery timestamp. Counts refer to the retained
observations, not all incidents. Offset-free tracker timestamps are interpreted
as UTC before display in MYT.

`threat_daily.py` saves bounded, atomic daily snapshots in
`.intel-cache/threat-daily-v1.json`; tracker metadata use
`.intel-cache/threat-ransomware-v1.json`. Both follow the existing non-public,
ZIP-export-excluded cache rules. Unavailable data are shown as unknown, and a
measured zero is kept distinct. Failed refreshes retain prior observations and
show per-source freshness and coverage. Daily disk-write failures are visible
while the briefing remains available in memory.

`GET /api/ransomware-intelligence` returns tracker catalogues, claim metadata,
related news name matches, and daily briefing history. `?refresh=1` requests a
tracker refresh. It uses the same same-origin browser checks and no-store headers
as the existing public intelligence endpoints. RansomLook data are attributed
under [CC BY 4.0](https://www.ransomlook.io/about); MISP and archived Ransomwatch
references are linked in the source panel. No external daily messages are sent.

### deepdarkCTI source

The [fastfire/deepdarkCTI repository](https://github.com/fastfire/deepdarkCTI) is
integrated as a **daily-refreshed curated reference**. Select **Threat intelligence
→ Ransomware catalogue & claim tracker → Catalogue coverage → Listed by
deepdarkCTI** to filter its entries. Group popups show publisher listing names,
site-status labels, source-row counts, and a link to the GitHub source table. The
tracker source panel links the repository and its forum, threat-actor-channel,
and CVE-reference documents.

`deepdark_cti.py` extracts only name and status metadata from the public
`ransomware_gang.md` table. Monitoring-tool/index rows are excluded. Explicit site
purpose suffixes such as `(Dark)`, `(Deep)`, and `(Victims request ID page)` are
combined under their base name; unresolved aliases and version qualifiers remain
separate. Multiple publisher labels, including conflicting ONLINE/OFFLINE labels,
are preserved. They describe source listings, not independently checked endpoint
availability, gang activity, confirmed attribution, incidents, or current exploits.
The source contributes catalogue names and reporting name-match leads, not claim
posts or new CVE/KEV findings.

The collector fetches the fixed GitHub raw Markdown file and does not follow its
listed destinations. Listed site URLs, login columns, contact IDs, and RSS target
URLs are not retained. Other repository categories are available as GitHub
references; their channels or sites are not automatically monitored. Invalid or
oversized tables (over 4 MiB or 10,000 lines) fail visibly while successful cached
metadata remain available. Per-source TTL checks ensure new or due sources are
queued even when the aggregate cache was refreshed by another provider.

### Edit tool URLs

Open **Administrator maintenance** from the page footer, sign in, and select
**Edit URL** on a maintenance card. Enter its full `http://` or
`https://` address, and select **Save URL**. Internal IP addresses, DNS names,
IPv6 hosts, ports, paths, queries, and external URLs are supported. For example,
SpiderFoot can move to a new LAN IP or port, and Microsoft Entra ID can use a
different cloud URL. **Cancel**, Escape, or clicking outside the popup discards
unsaved edits. **Restore default** saves the original catalogue destination.
SEC//OPS's own Vulnerability Intelligence and Monthly Intelligence page links
remain fixed.

Changes apply to everyone using this portal, survive service restarts and browser
refreshes, and update the public launch lists. Open pages recheck saved
links when made visible and once per minute. Saved addresses load before tool
links become available; a load failure offers a retry, and a later refresh failure
keeps the last loaded addresses with an explicit message. Concurrent edits to the
same tool are rejected until the editor is reopened with the latest URL.

`tool_links.py` reads catalogue defaults and atomically stores only overrides in
`tool-links.json` beside the application. The file is created on the first save,
is included in project ZIP exports, and is not directly served by the web server.
`GET /api/tool-links` returns effective tool URLs; `POST /api/tool-links` accepts
`{"toolId":"spiderfoot-cti","url":"https://scanner.example.test/newscan","previousUrl":"…"}`
with an authenticated administrator session, the existing same-origin action checks, JSON content type, and
`X-SECOPS-Action: tool-link-update`. A `null` URL restores the catalogue default.
Only existing tool IDs can be edited, and addresses must use HTTP(S) without
embedded login credentials. Saving an address does not contact its destination.
Tool cards and Edit URL dialogs are removed from public pages. Tool directory
and Threat intelligence resources use read-only lists.
All 31 maintenance cards, including the 28 editable external/internal tool links,
are available under `/maintenance.html` after administrator authentication.
The read-only `/api/tool-links` endpoint supports tool access after sign-in;
unauthenticated reads and writes are rejected even if called directly.

### Administrator maintenance access

`admin_auth.py` stores only a salted scrypt password hash in the local
`.admin-auth.json` file (mode 0600). This file is excluded from source control,
portal ZIP exports and public static serving. No default password is embedded in
JavaScript or HTML. The standalone login page is `/login.html`. All SEC//OPS
pages, data APIs, saved tool addresses and portal downloads require a valid
server session. Opening a page directly redirects to login; data APIs return
401 without processing the request. HEAD follows the same authorization and
static-file allowlist as GET. Responses use `Cache-Control: no-store`.
The same existing administrator account unlocks the portal and maintenance;
this change does not introduce separate viewer accounts or roles.

Sessions use opaque random tokens and expire after 30 minutes on the server.
HTTPS cookies are host-only, Secure, HttpOnly and SameSite=Strict. Sign-out
invalidates the server token; changing the password requires the current password
and invalidates other sessions. Five failed attempts in five minutes temporarily
limit sign-in. Sessions also end on service restart. HTTPS is required for remote
administrator authentication; loopback HTTP is supported for local development.
The password form in Maintenance supports changing the administrator password.

To set or reset access locally on the portal host, run:

```bash
python3 admin_auth.py set-password
```

Enter and confirm a password of 12–128 characters when prompted; it is not put in
shell history. A reset is noticed by the running service and invalidates previous
sessions. When moving a portal export to another computer, configure a new local
administrator password there. Sign out is available in each workspace header.
Expired sessions return to login; restored tabs recheck their session before
showing content. See [Portal login deployment](PORTAL-LOGIN.md) for the Nginx
guard needed on direct terminal and Guacamole routes.

## Run locally

Requires x86-64 Linux with glibc, Python 3, and `/usr/bin/bash`.

```bash
chmod +x start-secops.sh
./start-secops.sh
```

Open <http://127.0.0.1:8080>.

The bundled `ttyd` runtime and shared libraries are included under `portable/`,
along with their copyright and license notices.

## Documentation

- [Portable runtime and trusted LAN setup](PORTABLE-README.md)
- [Guacamole deployment and database secret setup](guacamole-deployment/README.md)

The terminals provide a shell as the user who starts the portal, without a
terminal login screen. Keep access limited to your machine or a trusted network.

## Live Overview

The main page includes five expandable status cards: Services, Host, Terminals,
Backups, and HTTPS. Readings refresh every 30 seconds while the page is visible;
the server shares a 15-second cache across browsers. Missing platform tools are
reported as unavailable, and failed refreshes mark previous readings as stale.
The read-only endpoint is `/api/overview`.

The HTTPS check connects only to the local gateway on `127.0.0.1:443`, verifies
`secops.local`, and trusts the public CA in `certs/secops-local-ca.crt` in
addition to the system trust store. Override these defaults with
`--https-hostname=YOUR_HOSTNAME --https-port=443`, or disable the check with
`--https-hostname=` when starting the portable HTTP runtime.

The Backups card tracks the newest project ZIP and the newest nonempty `.dump`,
`.sql`, or `.sql.gz` file directly inside `backups/guacamole/`. Store separately
created Guacamole database dumps there with restricted permissions to track
their age. Both types are flagged for review at seven days. File dates do not
verify a successful dump or restore. The entire `backups/` directory is excluded
from project ZIPs and version control; database files cannot be downloaded
through the portal. No database backups are created automatically.

## Monthly threat intelligence

Open the **Monthly intelligence** card on Vulnerability Intelligence, select
**Monthly Vulnerability Intelligence** under the tool directory's **Vulnerability
management** category, or visit `/monthly-intelligence.html`. This separate page
groups CISA KEV additions, critical CVEs published in NVD, related public news,
and vendor advisories by month. CVE lookup and OS/build comparison remain on
`/vulnerability-intelligence.html`. Older `/#intelligence` and
`/vulnerability-intelligence.html#intelligence` links redirect to the monthly page.
The default follows the current month in
Asia/Kuala_Lumpur automatically; the selector covers the last twelve months.
KEV uses CISA's date-added field. NVD uses publication dates converted to
Malaysia time and CVSS v3/v4 scores of 9.0–10.0. The highest qualifying score
and its publishing authority are shown; scores can come from NVD or a CNA.
Rejected CVEs are excluded and results from v3/v4 queries are deduplicated.

The Product filter accepts a product, distro, or vendor name. Suggestions include
the complete loaded KEV catalogue and configured advisory families, including
products with no entries in the selected month. It narrows all four lists and their counts,
combines with the search inside each view, and stays selected across month/tab
changes and source refreshes. Clear filter restores all products. NVD product names
come from affected-product metadata and vulnerable CPE entries; news inherits
product names through exact CVE references. Records without product metadata
remain visible with no filter and may be excluded when filtering. Existing NVD
caches refresh automatically to add product metadata.
FortiGate also matches Fortinet FortiOS, and Cisco ISE/ISE match Cisco Identity
Services Engine. Alias matching stays within those product families.

### Yearly vulnerability trends

The top of **Monthly intelligence** includes a January–December line chart for
Low, Medium, High, Critical, and CISA KEV, with a year selector covering the current
and previous four calendar years. Hover or tap a month for a count tooltip, use
the month buttons for keyboard access, or open the coverage table. Legend
checkboxes toggle lines and rescale the shared count axis. The chart covers all
products; the product/month filters below continue to apply only to monthly lists.

NVD series count unique, non-rejected CVEs by publication month in Malaysia time.
Each CVE is classified once using its highest published CVSS v3/v4 base score:
Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0. CVSS 0.0 and
unscored/v2-only records are shown separately in month details/table and are not
forced into Low. CISA KEV counts catalogue additions by `dateAdded`, independently
of CVE publication. KEV overlaps severity categories, so the five lines must not
be summed as a unique-CVE total. News and vendor headline ratings do not change
these series.
The annual collection includes primary and secondary NVD/CNA ratings, whereas
the monthly Critical CVEs card follows NVD's filtered API results and its own
refresh time. Their counts can differ; neither view establishes exposure of
installed assets.

The read-only `/api/intelligence-trends?year=YYYY` endpoint returns cached counts
immediately. One background worker backfills NVD publication months, newest first,
using the same shared 6.5-second NVD request spacing as monthly lists and CVE lookup.
The initial history can take several minutes. Only completed monthly collections
become plotted NVD counts; missing/future months stay blank. Failed collections
retain previous successful counts with source status and timestamps. CVSS updates
can revise historical categories; the data is not a frozen month-end report.

Current-month counts refresh hourly and closed months daily. The persistent
five-minute monitor queues the current year without a browser open, detects new
Malaysia months/years, and finalizes the previous month's last interval. The chart
polls progress automatically, follows the current year by default, and labels the
current month as month to date. Hollow points indicate month-to-date or cached
readings. Cache files are small aggregate records under `.intel-cache/trend-*.json`
and survive restarts; no installed-asset data is collected.
A KEV snapshot fetched before a new month begins does not become a measured zero
for that new month: the point stays blank while a new catalogue fetch is queued.

References: [NVD publication-date API and pagination](https://nvd.nist.gov/developers/vulnerabilities),
[CVSS severity bands](https://www.first.org/cvss/v3.1/specification-document#Qualitative-Severity-Rating-Scale),
and [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

### Vendor advisory sources

| Technology | Source used |
| --- | --- |
| Microsoft | PatchLens public dataset, including product names, patch dates, publisher severity, and MSRC advisory links |
| Ubuntu | Canonical security-notices JSON, paginated up to 200 recent notices per refresh |
| Debian | Debian Security Tracker's structured DSA list, including package names and CVE references |
| Oracle Linux | Oracle's official monthly `el-errata` announcement archive; security ELSA records only |
| Red Hat / RHEL | Official Red Hat Security Errata RSS |
| Cisco / Cisco ISE | Cisco PSIRT RSS, including advisory ratings and CVE references supplied in the feed |
| Fortinet / FortiGate | Fortinet PSIRT RSS, including native CVSS scores, explicit product references, and revision dates |
| Kali Linux | Official release/security announcements; these are labelled as announcements, not package security advisories |

Advisories include all publisher severities and entries published or revised in
the selected month. The table shows the publisher rating separately from NVD
scores and adds exact-CVE KEV/NVD matches when available. Vendor timestamps are
normalised to UTC dates; date-only publication and revision fields retain their
source date. Product references do not validate an installed product/version.
Debian advisories are not automatically treated as confirmed Kali fixes.

Vendor sources refresh every thirty minutes, with four concurrent provider
requests and one monthly vendor collection job at a time. Each source retains
its previous successful data on failure. RSS coverage is limited to the
publisher's feed window plus locally collected history. Ubuntu history beyond
200 recent notices and PatchLens results beyond 3,000 records are flagged as
incomplete. Empty PatchLens months show its latest available patch date, so a
working API with no current-month entries is distinguishable from an outage.
Monthly advisory caches retain up to 6,000 records under `.intel-cache/`.

Source references: [PatchLens](https://www.patchlens.io/),
[Ubuntu notices](https://ubuntu.com/security/notices),
[Debian security](https://www.debian.org/security/),
[Oracle errata](https://oss.oracle.com/pipermail/el-errata/),
[Cisco security RSS](https://sec.cloudapps.cisco.com/security/center/rss.x?i=44),
[Fortinet PSIRT](https://www.fortiguard.com/psirt),
[Kali update policy](https://www.kali.org/docs/policy/kali-linux-security-update-policies/).

The read-only `/api/intelligence?month=YYYY-MM` endpoint refreshes sources in
background workers. While the persistent portal service is running, a background
monitor checks every five minutes, keeping collection active even with no browser
open and advancing to the current month automatically. CISA's public JSON feed is refreshed hourly, with the
official `cisagov/kev-data` mirror as a fallback. NVD queries refresh every six
hours, paginate, and run at least 6.5 seconds apart to respect the public API
limit. No API key is required. News headlines come from the BleepingComputer,
SecurityWeek, and The Hacker News RSS feeds, refreshed every thirty minutes.
Refresh intel requests an update, with a one-minute minimum between attempts
and a five-minute backoff after failures. The visible page checks progress
every ten seconds during updates and every five minutes otherwise.

Public feed data is cached under `.intel-cache/`, excluded from Git and project
backups. Successful data survives restarts; failed updates retain prior data
with stale/partial labels and per-source update times. RSS history is limited;
saved headlines accumulate for up to 400 days, capped at 5,000 stories. This
does not provide a complete retrospective news archive or frozen month-end
reports. News tags match exact CVE identifiers against KEV or the selected
month's NVD critical list; other criticality claims are labelled as reported.
No article body is displayed. These public lists do not establish exposure of
your assets, and CISA action dates are displayed as source reference dates.

Official sources: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[CISA's official mirror](https://github.com/cisagov/kev-data),
[NVD API documentation](https://nvd.nist.gov/developers/vulnerabilities).

## CVE lookup

The **CVE lookup** card or **Open CVE lookup** button on Vulnerability Intelligence
opens a popup containing the search form, results, impact/applicability, and
published remediation references. Close it with Close, Escape, or the backdrop;
focus returns to the opening control. The lookup and its result are retained when
reopened. The optional OS/build checker opens above the lookup and returns to it
when closed. Internal result links scroll inside the lookup popup. Legacy
`#cve-lookup` links open the popup directly.

The lookup accepts an exact CVE identifier and
searches external sources only. It works independently of the monthly product
and date filters, including older CVEs and every severity. No internal assessments,
asset tools, exports, credentials, or private files are searched or sent to providers;
public requests contain the entered CVE ID.

The page starts with three work-area cards: CVE research, Patch & remediation,
and Monthly intelligence. The remediation card directs users to CVE lookup until
a result is available, then links to that CVE's remediation references. Result cards separate
Impact & applicability from Patch & remediation. The Monthly intelligence card
opens its own page; monthly source polling runs there. Monthly cards group KEV and NVD
critical findings together, with vendor advisories and news in supporting coverage.
Selecting **View KEV entries** or another monthly card opens its list in a modal
popup on the current page. The popup retains the selected month and product,
with view tabs, search, entry details, and pagination inside. Close it with the
Close button, Escape, or a click on the backdrop; focus returns to the card that
opened it. The background stays inactive while the popup is open.

Red priority states indicate a fresh KEV match, a published CVSS v3/v4 score of
9.0–10.0, or an explicit publisher-critical rating. Monthly priority counts follow
the selected month and product filter; publisher-critical advisory counts remain
separate from NVD CVE counts. High scores and stale-only priority evidence use
amber, while unavailable or empty data never implies a clean asset. Rejected
records suppress active red priority. Labels explain the reason alongside color;
news headlines alone do not establish verified priority, and CISA action dates
are not treated as local overdue deadlines.

Direct queries use NVD's exact-CVE API, the CVE Program/CNA record, the public
GitHub Advisory Database, Microsoft
PatchLens, Red Hat's CVE API, Canonical's Ubuntu CVE pages, Debian Security
Tracker, and Google News RSS search. KEV status comes from the complete CISA
catalogue used by monthly intelligence. The lookup also matches the exact CVE
against saved **public** vendor advisory feeds across all collected months and
the BleepingComputer, SecurityWeek, and The Hacker News headline archive.
Cisco, Fortinet, Oracle Linux, and Kali coverage uses those saved official feeds
plus references supplied by the live CVE records. A missing feed match is not
a complete historical vendor search. Links to advisory pages are displayed;
arbitrary referenced pages are not fetched by the server.

Results include the description and its source, each publisher's CVSS ratings,
record status and dates, named products, KEV addition/action dates, advisory
references, and related headlines. Scores remain attributed when publishers
disagree. Rejected CVEs are flagged. Source coverage distinguishes live API
responses, missing records, failures, stale data, and partial feed history.
Google News search results without the exact identifier in their feed metadata
are labelled as related search results. Headline metadata does not confirm
exploitation, affected versions, installed exposure, or an available fix.

### Impact and applicability

CVE lookup also displays a source-attributed impact breakdown: affected OS or
firmware where explicitly identified, reported platforms and distribution releases,
dependency package identifiers and ecosystems, affected version ranges, native
release statuses, and published first patched versions for that CVE. An OS listed
only as an NVD configuration condition is labelled as context rather than marked
vulnerable. Negated NVD rules are also kept out of affected-OS summaries.

NVD CPE matches and modern affected-product data, CVE publisher metadata, Red Hat
package states, and recognized Ubuntu/Debian release tables supply applicability.
GitHub's public exact-CVE query adds reviewed package advisories, ecosystem names
(such as Maven, npm, or pip), branch-specific version ranges, and explicitly
published first patches. Up to 100 GitHub advisories and 240 combined component
entries are displayed; capped results are labelled. Public provider rate limits
or outages leave other source results usable.

CVSS v3/v4 vectors are translated into confidentiality, integrity, availability,
access, privilege, and interaction requirements, with the publishing authority
shown. CWE classifications have brief explanations where available. This is a
deterministic interpretation of published metadata, not an invented exploit or
severity assessment. Vendor solutions and workarounds are shown when present in
the CVE record. Missing fields remain unspecified; range boundaries are never
automatically treated as confirmed patched versions. Distro backports, fixed
package versions, unaffected releases, and unknown statuses remain distinct.

The component list can be filtered by packages, OS/firmware, affected entries,
or context/other statuses. It does not inspect local assets or dependency trees,
and it cannot determine whether a library is a direct or transitive dependency
of an unexamined application. Existing lookup caches retain their previous
results while refreshing the richer metadata. Rejected records suppress active
impact and applicability claims.

Public package source: [GitHub global security advisory API](https://docs.github.com/en/rest/security-advisories/global-advisories).

### Optional OS and build correlation

After a CVE lookup, open **Impact & applicability → Check OS & build** to launch
the optional comparison in a popup on the current page. The fields, results, and
source evidence stay inside the popup. Close it with Close, Escape, or a click on
the backdrop; focus returns to the opening button. Closing and reopening retains
the current CVE's selection and comparison. Clear or a new CVE resets the check.
Select a published OS/product or distribution release, then its component/package
and any separately listed platform/architecture. Enter the full installed version
or build/revision and select **Compare build**. The check is optional and runs
inside the browser tab; entered OS, package, and build details are not sent to
the server or public providers, and are cleared when switching CVEs or using Clear.
Source updates preserve a valid selection and recompute an existing comparison.

Results distinguish a published affected-range match, conditional configuration
match, a package below a published fix, a fix reference met, an outside-range
comparison, release-only publisher status, and unconfirmed/conflicting/stale data.
Evidence keeps source links, timestamps, release scope, range inclusivity, and
fixed-version references visible. Red marks an affected-range match; a version
match still requires checking publisher configuration conditions. An outside-range
result is limited to compared records and does not certify an asset unaffected.
Rejected CVEs disable the check. The suggested-step workflow remains removed.

Numeric dotted ranges support complete versions/builds, with Windows `build.revision`
shorthand expanded only when explicit Windows source ranges use `10.0.build.revision`.
Windows release names alone are not treated as installed-build rules. Ubuntu/Debian
fixed-package comparisons use Debian epoch/upstream/revision ordering within the
selected release and package. A Debian release-table version is only recognized
as an exact reported fixed-build reference, never inferred to be a first fix.
RPM versions are not numerically ordered; only exact published fixed references
can match. Custom/git range ordering, status-change expressions, incomplete
versions, missing source proof, and unmapped products remain unconfirmed. OS rows
marked as configuration context never establish vulnerability of the OS itself.

Comparison references: [NVD applicability statements](https://nvd.nist.gov/developers/vulnerabilities),
[Debian version ordering](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version),
and [Microsoft build/revision notation](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information).

### Patch and remediation

Each CVE result includes a **Patch & remediation** card and section.
Select a reported component to focus the remediation references on
its package, product, OS/firmware branch, or distribution release. Affected
ranges and explicitly published first fixes stay linked to their sources.
Fixed-release references are distinguished from source-reported affected ranges;
host context and unaffected entries without fix references are excluded from
patch targets. Up to 80 grouped targets are shown, with collection limits labelled.

The section displays publisher solution/workaround text, CISA catalogue actions,
affected patch targets, published fixes, and update references. The suggested
step-by-step workflow has been removed from the page, including its navigation
counts and component-specific deployment suggestions.

PatchLens KB identifiers and Red Hat RHSA/build references are displayed when
provided by their public records. NVD/CNA references retain publisher patch and
mitigation tags. KB/build entries remain reference facts rather than proof of
installed exposure or the latest supported update. CISA action dates are source
reference dates, not automatically assigned local deadlines. Stale evidence stays
labelled. Rejected CVEs do not receive an active patch plan.

Remediation information is read-only. The portal does not install patches,
run commands, alter services, scan internal assets, or mark a deployment remediated.
It does not derive fixed versions from vulnerable-range endpoints, compare version
strings to select a universal upgrade, or invent vendor-specific workarounds.
Earlier lookup caches remain usable while refreshing the new patch metadata.

The read-only endpoint is `/api/cve-lookup?cve=CVE-2021-44228` (optional
`&refresh=1`). It returns progressively while daemon workers fetch sources;
the interface checks every three seconds while a lookup is running. At most
two CVEs refresh concurrently with four public-source connections. NVD shares
the monthly collector's 6.5-second request spacing. Successful source responses
are cached for an hour; manual requests have a one-minute minimum and errors
a five-minute retry interval. Failed updates retain previous source data with
stale labels. Up to 128 lookup caches persist in `.intel-cache/`; these contain
public metadata and are excluded from project ZIPs. This searches the configured
sources, rather than claiming exhaustive coverage of the Internet.

## Local configuration

Credentials, local certificates, generated backup archives, and Python caches
are excluded from version control. Create a fresh Guacamole database secret
using the deployment instructions before starting that stack. Host-specific
Nginx and service files may need their paths and hostnames adjusted after cloning.

## Checks

Run the backend checks with `python3 -m unittest discover -s tests -v` and check
JavaScript syntax with `node --check` for `app.js`, `catalog.js`, `tools.js`,
`workspaces.js`, `overview.js`, `intel.js`, `intel-trends.js`, `threat-intel.js`, `ransomware-intel.js`, and `cve-lookup.js`.
Run the browser-side correlation rules with `node --test tests/test_cve_build_check.cjs`.
Run receiver and priority aggregation checks with
`python3 -m pytest -q tests/test_honeypot_receiver.py tests/test_honeypot_heatmap.py`.
The heatmap browser check uses an isolated temporary receiver and Chromium:
`python3 tests/browser_honeypot_heatmap.py` (test-only dependencies: Playwright,
pytest and jsonschema; system Chromium at `/usr/bin/chromium`). Also syntax-check
`honeypot.js` and `honeypot-heatmap.js` with `node --check`.

### Shodan intelligence

Administrator maintenance → Integrations → Shodan lets an administrator save, replace, remove and test a Shodan API key. Enter the key there rather than sharing it in chat. The key is stored on the portal host in `.provider-secrets.json` (owner only, mode `0600`); it is never returned by the settings API, embedded in the browser, or included in project ZIP exports. This is a local protected credential file, not encrypted storage. Preserve it separately if migrating the server. Existing administrator access and tool URL settings are unchanged.

In **OSINT → Public lookup**, choose **Public IP address**, **Domain**, or **Organisation**, expand the source selector and explicitly select **Shodan API**. Reload OSINT after configuring the key. The existing Shodan browser search remains available separately. The API source is disabled until configured and is excluded from recommended selections. Saving a key and opening a page do not query Shodan; **Test connection** checks the account plan and query credits. Invalid keys, plan limits and empty results have separate states.

The integration reads Shodan’s existing index only. IP lookup returns current indexed host details; domain and organisation searches use the first search page (up to 100 service matches grouped into at most 10 hosts). Filtered searches may consume query credits and require the appropriate account plan. Results show public IPs, organisation, ASN, reported OS, hostnames, ports, product/version, observation dates and provider-reported CVE associations with links to SEC//OPS CVE lookup. Raw banners, HTML, screenshots and contact fields are excluded. A CVE association does not establish exploitability; verify product, version and configuration.

Requests use only the fixed HTTPS Shodan API, refuse redirects, cap response size and request rate, and permit one provider request at a time. Repeated identical lookups use a bounded in-memory five-minute cache; rotation/removal of the saved key invalidates access to previous cached lookups. No lookup history is written to disk. Authenticated provider verification requires a valid user-supplied API key.

Provider references: [Shodan REST API](https://developer.shodan.io/api), [query credits](https://help.shodan.io/the-basics/credit-types-explained).
