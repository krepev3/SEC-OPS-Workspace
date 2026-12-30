# SEC//OPS changelog

This log tracks SEC//OPS milestones independently of Meercata releases.
Sensor versions below describe compatibility. This project uses the private
GitHub repository `krepev3/SEC-OPS-Workspace`.

## Unreleased

### 2026-12-29 · Sensor filters

- Limit the event history and heatmap dropdowns to registered sensors.
  Reset a removed selection to **All sensors** and reload the results.
- Preserve stored alerts and aggregate counts, including after the last
  sensor is removed. The receiver API and data format stay unchanged.

### 2026-12-29 · Larger, zoomable sensor topology

- Enlarge the map and add an expanded view, zoom controls, Fit and
  background panning. Keep sensor health and management available in both views.
- Add a sensor picker for larger inventories. Distribute sensors across
  columns when space permits and keep links aligned as nodes move.
- The change affects the portal display only. Existing Meercata reports,
  sensor credentials and receiver APIs remain compatible.
- Verified the map with 32 temporary sensors in Chromium and Firefox.
  Chromium checks also covered touch input, zoomed dragging, the sensor
  pop-ups and the ten-second capture refresh.

### 2026-12-29 · Honeypot monitoring and sensor management

- Receive Meercata IDS alerts over authenticated HTTPS and show P1, P2
  and P3 activity in the heatmap and event history. Keep historical
  alerts available when an administrator removes a registration.
- Support sensor-generated keys, connection testing and activation.
  Administrators can manage all registrations from Collection status
  or open one sensor's controls from its gear on the topology map.
- Show capture loss, report freshness and the monitored interface.
  Support draggable nodes and a per-sensor network view with IP addresses,
  default gateways and DNS servers when supplied by the sensor.

**Compatibility.** Meercata dev36 introduced optional capture reports
every ten seconds. Dev37 added optional network details. Alert delivery
works independently of both features. The map shows logical connections.
Dedicated decoy interaction logs remain a separate milestone.

**Verification.** The isolated portal checks covered alert intake, pairing,
key handling, desktop and mobile management, session expiry and the heatmap.
The local integration also received two network reports 10.09 seconds apart.

**Stabilization.** Keep checking delayed and stale reports, recovery after
network interruptions, and alert delivery across registration changes.
Track sensor-side changes in Meercata's own changelog.

See [Honeypot receiver operations](HONEYPOT-MEERCATA.md) for configuration
and recovery procedures.
