# Meercata receiver in the Honeypot workspace

The portable portal accepts Meercata v1 delivery envelopes at
`POST /api/honeypot/meercata/events`. Nginx terminates verified HTTPS and
forwards to the loopback-only portal backend. The endpoint checks a per-sensor
bearer credential, the Idempotency-Key/content identity, the fixed event schema,
and the registered IDS capture interface. Redirects and browser sessions are
not part of sensor authentication.

Accepted IDS alerts and health transitions are committed to private SQLite
storage with FULL synchronous commits before 2xx acknowledgement. Repeated
event IDs within the same sensor are acknowledged without adding rows, including
after a process restart. A token cannot read browser history. Administrator
sessions protect GET history/status; raw event fields are rendered as text.

Private state is outside the web root and project ZIP exports:
`~/.local/state/secops/honeypot/`. The service user owns the directory at 0700
and files at 0600. Only token digests are stored in sensors.json. Raw credentials
are provisioned separately for the Meercata worker, root:meercata mode 0640.
Do not put credentials in JavaScript, URLs, project archives or chat messages.

The receiver accepts only bounded, unambiguous JSON bodies (256 KiB), with four
concurrent ingest slots and a five-second body-read timeout. Storage is limited
to 50,000 events and 128 MiB of SQLite pages. Full/unavailable storage returns a
retryable failure, preserving sender queues; it never acknowledges dropped
events. Existing duplicates can still be acknowledged at capacity. There is
no automatic history deletion. Administrators must plan retention before
capacity is exhausted. SQLite backups must use its backup API or a stopped
receiver, rather than copying a live database without coordination.

`GET /api/honeypot/meercata/events` supports sensor, kind, priority, before and
limit filters. Limits are 1–100. The dashboard distinguishes event arrival from
the latest generated health transition; neither proves continuous packet
capture. Health transitions are shown only if that channel has been enabled on
the sender. Dedicated honeypot/decoy sources remain a future integration.

History uses compact, collapsed log rows inside a scrollable panel. Each row
shows its received time in MYT, sensor, reported rule priority or health type,
message and network endpoints. Click a row (or use Enter/Space on its summary)
to expand fields, including separate detection/reported and arrival timestamps.
Raw event JSON has its own disclosure inside the expanded row. Long messages
are truncated in the log line and shown fully in the details. Narrow screens
keep the line compact, with sensor/endpoints available in expanded fields and
horizontal scrolling for longer rows. Open rows, raw evidence and scroll/focus
are preserved across successful visible-page polling when those events remain
on the current page. Private details are cleared when access is lost or the tab
is hidden. Existing filters and Older/Latest pagination remain available.

## Priority activity heatmap

The Honeypot page includes a P1 (red), P2 (amber), P3 (blue) heatmap. These are
the Suricata rule's reported priorities, not a separate incident severity or
proof of successful exploitation. Choose 24 hourly buckets, 7 daily buckets or
30 daily buckets, optionally scoped to one sensor. Buckets follow
Asia/Kuala_Lumpur (MYT); the current hour/day is partial, so these are calendar
bucket views rather than exact rolling durations. Counts use each original
`alert.timestamp`, not the forwarder's `generated_utc` or receiver arrival time.
Invalid, timezone-less and future detection times are excluded and reported.
Health transitions and P4 are excluded from this chart, but remain in history.

Counts cover all retained, accepted matching alerts, independently of the
history page's 50-record limit. The shared logarithmic color scale is relative
to the largest cell in the current view; each cell also displays its exact
count. Zero means no stored matches, not verified continuous capture or delivery.
An unconfigured or inaccessible receiver shows unknown counts rather than
fabricated zeros. Counts refresh every 15 seconds while the page is visible.

Select a priority card or a time cell to open supporting alerts in a popup,
with detection and arrival times shown separately. Evidence is rendered as
text. Popup pages show up to 50 records in newest-arrival order, with Older and
Newest controls. A timestamp anchor preserves the original selection's time
boundaries across hour/day rollover. Delayed deliveries can still add records
to that interval; this is not an immutable export. Close with Close, Escape or
the backdrop. Hidden tabs clear displayed records and reload on return.

`GET /api/honeypot/meercata/heatmap` uses the existing administrator session and
same-origin checks. A sensor bearer credential does not grant chart access.
Filters: `window=24h|7d|30d`, optional `sensor`; add `priority=1|2|3` for evidence,
optional zero-based `bucket`, `before` cursor and `limit=1..100`. The returned
`generatedAt` may be passed as `anchor` to freeze time boundaries (valid for up
to 31 days). Duplicate/unknown parameters and invalid selections return 400.
The read endpoint aggregates the bounded retained SQLite history; it does not
change event identity, ingestion, sensor configuration or storage retention.
Chart coverage stops where retained history or delivery stops. Larger future
storage limits may require indexed time aggregates rather than this bounded scan.

Dependencies: Python 3.11+ and jsonschema 4.x. Keep the backend on loopback and
use the existing HTTPS reverse proxy. It trusts X-Forwarded-Proto only from a
loopback peer, so untrusted clients must not have direct backend access.

After installation, open Honeypot project, sign in through Administrator
maintenance and return to the page. Receiver configuration and event history
are separate from the administrator password/session store. Provisioning and
sender activation are operator-run deployment steps; source tests do not
establish a live sensor connection.

## Administrator API management

Open **Administrator maintenance → Meercata API management** (`/maintenance.html#meercata-api`),
also linked from Honeypot collection status. View/copy the ingest endpoint,
registered sensors, capture interfaces, enabled/revoked access, retained event
counts and last accepted arrival in MYT. Counts cover retained history; delivery
freshness does not establish continuous capture health. Storage failures show
unknown counts, and full storage is flagged. Refresh delivery status retrieves
receiver metadata; it does not contact a sensor or inject a test event.

Registering a sensor generates a new 32-byte URL-safe token. The list masks the
key. Administrators can use **Show API key** to reveal/copy the current saved
value in a popup. Closing the popup, hiding the tab or reaching 60 seconds clears
the displayed value. Keys are never included in GET metadata, browser storage,
server logs or project exports. Only a digest is saved in the sensor registry;
an encrypted display copy is kept separately as described below. Store the key securely and
configure it in the sender's existing protected credential file separately.
This page does not install, restart or change the Meercata sender. Do not put
the token in URLs, command arguments, screenshots or chat. Explicit clipboard
copies remain in the system clipboard until you replace or clear them.

The current capture interface must match exported IDS events. Sensor IDs and
capture interfaces are fixed at registration. API tokens grant ingestion only,
not dashboard, administrator or history access. Existing Meercata v1 envelopes,
JSON content type, bearer header and matching Idempotency-Key remain required.
Use the verified HTTPS portal endpoint in production, even if using the
loopback HTTP interface for local portal development.

Replace API token and Revoke access both require typing the exact sensor ID.
Replacement immediately invalidates the previous token; update the protected
sender credential to resume delivery. Queued events can retry using the new
credential, retaining their original identities and deduplication behavior.
Revocation disables ingestion and discards the previous credential. It keeps
the registered sensor and all accepted history visible. Generate a replacement
token to restore access; an old revoked token never becomes valid again.
The receiver checks access again before committing an incoming event.

### Add or delete a sensor

In **Honeypot project**, open **Manage sensors**. Select **Add
sensor** to test a key generated by Meercata and activate the connection.
For manual provisioning, expand **Generate a key in SEC//OPS instead**.

On a registered sensor card, select **Delete sensor**, review the ID and
interface, then type the exact ID and confirm. This removes the registration,
saved key, configured hostname and pending connection tests for that ID.
It frees a registration slot. Meercata keeps running on the device and may
queue or retry deliveries until you update or disable forwarding there.
To keep the registration while disabling access, choose **Revoke access**.

Honeypot keeps accepted events, including after the last sensor is deleted.
The event history and priority heatmap dropdowns list registered sensors
only. **All sensors** includes saved events from removed registrations.
If the selected sensor is removed, its filter returns to **All sensors**
on refresh. Event history returns to the latest page and the heatmap keeps
its time window.
Reusing the same ID reconnects that history and keeps event deduplication.
Give a different device its own unique ID.

`GET /api/admin/meercata` returns metadata and opaque revisions, never a token
or token digest. POST at the same path uses the administrator session, existing
same-origin checks, HTTPS (or loopback development), JSON and
`X-SECOPS-Action: meercata-settings`. Actions include create, rotate, revoke,
delete, reveal, import, hostname, test-pair and activate-pair. Reveal requires
an authenticated POST. Requests carry `previousRevision`. Creation uses the
inventory revision. Rotation, revocation and deletion require the sensor
revision plus the exact ID in `confirmation`.
Stale updates return 409. Shared file locking coordinates browser operations
with existing CLI provisioning. Registry writes remain atomic, private and
fsynced. No registry migration occurs merely by viewing the page. Legacy
entries without the new optional boolean `enabled` remain enabled.

If a write response is interrupted, do not automatically retry the operation.
Reload settings and use Show API key if the current key has a saved display copy.
The registry remains limited to 32 sensors, and event retention/capacity is
unchanged. Deleting registrations does not reclaim event storage.

Run management and receiver checks with
`python3 -m pytest -q tests/test_meercata_management.py tests/test_meercata_deletion.py tests/test_honeypot_receiver.py tests/test_honeypot_heatmap.py`.
The isolated browser check is `python3 tests/browser_meercata_management.py`
(Playwright, pytest, jsonschema and system Chromium). It uses temporary sensor
credentials and event storage, never production token rotation or synthetic
production delivery.

### Display copies and sensor hostnames

New and replacement keys have an encrypted display copy. Legacy credentials
whose original value was never retained cannot be reconstructed from their
registry digest. After a successfully committed, authenticated event (including
an accepted duplicate), the receiver retains an encrypted copy of that valid
bearer key. This does not change the key or sender configuration. Failed
authentication and rejected events do not save credentials. Failure to save a
display copy never converts an already committed event into a failed delivery.
Refresh API management after the next delivery to see the key become available.

Alternatively, Import current key verifies an administrator-provided value
against that sensor's existing credential and saves its display copy without
rotation. A wrong key is rejected. Replaced or revoked credentials cannot be
revealed as the current key. Ordinary inventory responses contain only a
key-available flag; actual values require the protected reveal POST.

`api-secrets.json` is encrypted with the established `cryptography` Fernet
implementation. Its encryption key is in `api-secrets.key`. Both are private
0600 files in the receiver's 0700 state directory outside the web root. They are
excluded from project exports even with a custom state location. Protect both
when making a separate receiver backup. Access by the portal service account
to both files permits decryption; this does not protect against a compromised
service account. Missing, corrupt or unsafe key storage disables display and
key-writing actions; normal ingest authentication and access revocation remain
independent. At most two candidate key copies per sensor are retained to preserve
the previous display value if a registry save fails.

Each sensor card shows the Meercata sensor hostname and configured SEC//OPS
API hostname separately. The v1 event schemas do not report sensor hostnames.
Set sensor hostname stores administrator-configured metadata and labels its
source; it does not infer a machine name from an ID, IP address or gateway name.
The hostname is optional at registration and can be edited later without
changing credentials. Unknown sensor hostnames remain explicitly unconfigured.

Dependencies now also include `cryptography>=41`. Run the display-copy checks
with `python3 -m pytest -q tests/test_meercata_key_display.py`.

## API endpoint and receiver hostname

Authenticated Honeypot and API-management reads include connection metadata:
the configured HTTPS endpoint, hostname, port/path and receiver machine hostname.
The configured HTTPS gateway identity is supplied by the portal's
--https-hostname and --https-port settings, rather than inferred from a browser
Host header. Unknown gateway configuration is reported as unknown. These fields
contain no sensor tokens, token digests or administrator credentials.

Meercata dev29 revision 3 adds the matching read-only CLI and menu view:

    meercata alert-delivery connection
    meercata alert-delivery connection --json

The CLI reports locally configured receiver details and the local sender hostname;
it does not probe the receiver or read a credential file. A valid configuration
is separate from verified delivery.

### Pair a Meercata-generated API key

Start Meercata dev31 in a root terminal and select **2 → 9 → 5 → 2**.
Keep the terminal open. Choose **Add sensor** or **Pair sensor key**
on an existing enabled card. Enter the same sensor ID and capture interface,
paste the pending key and select **Test connection**. Once the matching sensor
responds, select **Activate connection**. The receiver replaces the key
only on activation. Confirm the sender reports success. If the sender stops,
resume the pending key with **2 → 9 → 5 → 6**.

The administrator actions `test-pair` and `activate-pair` use the same session,
origin, revision and encrypted display storage protections as key management.
The receiver stores only a digest for each of up to 32 temporary tests.
Tests expire after 60 seconds and need a live check within 10 seconds of
activation. A restart clears all tests. The HTTPS sensor POST at
`/api/honeypot/meercata/pair` uses bearer authentication. It reports readiness
or checks the active identity without inserting events or granting administrator
access. Existing enabled keys continue to work during testing. Revoked sensors
cannot be re-enabled by this flow. Testing does not drain the alert queue.

Run `python3 -m pytest -q tests/test_meercata_pairing.py` and
`python3 tests/browser_meercata_pairing.py "/path/to/Meercata v2.00"`
using the browser test environment. The latter uses a temporary TLS server,
temporary sensor configurations and a disposable administrator session.

## Live packet capture status

Open **Honeypot → Sensor capture & health** to see the logical network map.
Each registered sensor shows its ID, capture interface and current drop
status. With a fresh network report the sensor also shows its first IPv4
address, falling back to IPv6. Select the sensor to see all reported
addresses and prefixes for that interface. The addresses disappear when
the report expires. Dashed lines represent the external traffic context. The map does
not discover routers, physical links or the source of individual packets.
The receiver name comes from the configured SEC//OPS HTTPS gateway.

A solid line to SEC//OPS means the sensor has sent a recent report. A
report can indicate unavailable counters even when delivery works. A dotted
line means no fresh report is available. Select a sensor by clicking its
icon or pressing Enter or Space on the focused node. The inspector shows
the interval drop rate, dropped and total packets, rate since Suricata
started, last arrival time in MYT, API access and latest reported health
transition. Close it with Close, Escape or a click outside. Larger sensor
lists scroll within the map.

Use **Expand** to fill the portal window with the topology. **Collapse** or
Escape returns to the dashboard. The **+** and **−** buttons zoom the map,
including icons and labels. Clicking the percentage restores 100%.
You can also hold Ctrl and scroll over a sensor to zoom around it. With the
map focused, use **+**, **−** or **0**. Drag an empty area to pan with a
mouse or swipe the background on a touch screen.

**Fit** brings all sensors into view. Larger inventories use multiple
columns on wide screens. On phones, Fit can group a long, automatically
arranged list into rows for an overview. With four or more sensors,
**Locate sensor** moves to the selected device, highlights it and raises
the zoom to at least 100% for inspection. Zooming and panning leave saved
node positions unchanged.

Drag any sensor, the external network globe or the SEC//OPS receiver with
a mouse or touch. Links follow the nodes. Use Escape to cancel a drag.
With a node focused, use the arrow keys to move it or hold Shift for
larger steps. **Reset layout** restores the automatic positions for the
current screen layout. Wide and narrow layouts are separate. When browser
session storage is available the tab remembers positions across reloads.
Stored positions use opaque IDs and contain no IP addresses or credentials.
Moving nodes changes only this view. It has no effect on traffic or capture.

Click or tap a sensor to inspect it. **View events** opens its latest
history and **Network** shows interface details. Use the gear on a map
node to open **Manage sensor** directly. The same pop-up is available
from the health inspector and the globe’s selected sensor. It shows
only the matching sensor ID and interface. Close the window with Escape
or **Close** to return to the previous view.

Choose **Manage sensors** on the Collection status card or the SEC//OPS
receiver to open the full inventory in a pop-up, including **Add sensor**.
The **Administrator maintenance** link still opens the full page of cards.
Both views use the same administrator permissions, key handling and
confirmation steps. Opening a management window leaves capture and
forwarding unchanged.

Each paired dev36 sensor with `meercata-capture-report.timer` enabled sends
a report about every 10 seconds. The visible dashboard polls independently
every 10 seconds and refreshes the open inspector in place. Alert delivery,
historical event retention and heatmap counts are unchanged.

The HTTPS sensor POST and administrator GET use
`/api/honeypot/meercata/capture`. The server derives identity from the active
API key, checks the interface and accepts at most 1024 bytes. A report has
schema_version 1, interface, sampled_ms (UTC epoch milliseconds), and available.
Available reports include epoch, source, AF_PACKET packets and drops, and
the configured warning and critical percentages. Synchronize clocks. The
receiver rejects reports 30 seconds old or more, over 10 seconds in the
future, or older than the current sample. It holds one reading in memory per
sensor, with a fresh baseline after restart, key change or interface change.

Interval percentage is 100 × new drops / new packets. The packet counter
includes drops. Values at or above the sensor thresholds (normally 1% and 5%)
are labelled warning or critical. A new counter epoch, reset, source change
or gap outside 5–15 seconds starts another baseline. Idle, unavailable and
stale readings show no current percentage. Reports expire after 30 seconds.
A sensor with no reporter shows Awaiting report. This describes capture
loss on the sensor, independent of the last overall health transition.

### External network

Select the globe or focus it and press Enter. Choose a sensor to inspect
its interface type, link state, DNS servers, default gateways, IP addresses
with prefixes and sample time in MYT. With one sensor the map shows the
number of reported DNS servers. The dialog updates every ten seconds.
Expired readings, loss of access, disabled keys and interface replacements
clear the network values. A fresh link report alone cannot establish
Internet connectivity, DNS availability or cellular signal quality.

Update the portal before enabling the dev37 capture worker's
`MEERCATA_CAPTURE_NETWORK_ENDPOINT` opt-in for this exact HTTPS event URL.
The same authenticated capture request can then contain a bounded
`network` object. Existing counter-only reports remain valid. Addresses
include up to two IP prefixes per family. Gateways are per-family default
next hops for this interface in the main routing table. DNS comes from
NetworkManager on this interface only. Missing fields may reflect an
unavailable helper. The portal never substitutes its own network settings.

These settings can identify private network infrastructure. They are
visible through the existing administrator capture view while fresh, held
in memory and excluded from stored alerts, heatmaps and event exports.
