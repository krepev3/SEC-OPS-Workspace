"use strict";
(() => {
  const root = document.querySelector("[data-activity-root]");
  if (!root) return;
  const find = (name) => document.querySelector(`[data-activity-${name}]`);
  const el = (tag, text = "", className = "") => { const node = document.createElement(tag); node.textContent = text; node.className = className; return node; };
  const button = (text, action, className = "portal-button") => { const node = el("button", text, className); node.type = "button"; node.addEventListener("click", action); return node; };
  const fmt = (value) => typeof value === "number" ? value.toLocaleString() : "—";
  const quantity = (value, noun) => `${fmt(value)} ${noun}${value === 1 ? "" : "s"}`;
  const percent = (value) => `${value.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`;
  const date = (value) => { const time = new Date(value || ""); return Number.isFinite(time.getTime()) ? new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }).format(time) + " MYT" : "Not yet collected"; };
  const colours = ["#79cda7", "#83adf7", "#dbab69", "#b398e6", "#6ec6d2", "#e18a95", "#b9c978", "#7c8996"];
  const titles = { claims: "Public claim posts by actor name", reports: "Actor names in public reporting", attempt_reports: "Actor names in attempt-related reports" };
  const dialog = find("dialog");
  let data = null, page = 1, timer = null, request = 0, controller = null, opener = null;
  const perPage = 8;
  const stateLabel = (value) => ({ ready: "current", cached: "saved / partial", loading: "collecting", unavailable: "unavailable" }[value] || "unavailable");
  const link = (text, value) => {
    const node = el("a", text, "text-link");
    try { const url = new URL(value); if (["http:", "https:"].includes(url.protocol) && !url.username && !url.password && !url.hostname.endsWith(".onion")) { node.href = url.href; node.target = "_blank"; node.rel = "noopener noreferrer"; } } catch { /* Unresolved source remains plain text. */ }
    return node;
  };
  function metric(label, value, note) {
    const box = el("div", "", "threat-metric");
    box.append(el("span", label), el("strong", fmt(value)), el("small", note)); return box;
  }
  function close() { dialog.close(); }
  find("close").addEventListener("click", close);
  dialog.addEventListener("click", (event) => { if (event.target === dialog) { const box = dialog.getBoundingClientRect(); if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) close(); } });
  dialog.addEventListener("close", () => { document.body.classList.remove("activity-dialog-open"); (opener?.isConnected ? opener : find("refresh")).focus(); });
  function openRows(ids, heading, sourceOpener) {
    if (!data) return;
    opener = sourceOpener || document.activeElement;
    const snapshot = data, rows = snapshot.rows.filter((row) => ids.includes(row.id));
    find("detail-title").textContent = heading;
    const body = find("detail-body"); body.replaceChildren();
    body.append(el("p", `${snapshot.unit} · ${date(snapshot.windowStart)} → ${date(snapshot.windowEnd)}`, "threat-detail-note"));
    body.append(el("p", snapshot.measure === "claims" ? snapshot.methodology.claims : snapshot.measure === "attempt_reports" ? snapshot.methodology.attempts : snapshot.methodology.reports, "threat-detail-note"));
    let count = 0;
    function more() {
      for (const row of rows.slice(count, count + 8)) {
        const section = el("section", "", "threat-detail-section");
        const reportCount = (value) => `${fmt(value)} report ${value === 1 ? "match" : "matches"}`;
        section.append(el("h3", `${row.name} · ${snapshot.measure === "claims" ? quantity(row.value, "claim post") : reportCount(row.value)}`));
        section.append(el("p", `${percent(row.percent)} of the chart · ${quantity(row.claims, "claim post")} · ${reportCount(row.reports)} · ${fmt(row.attempt_reports)} attempt-related report ${row.attempt_reports === 1 ? "match" : "matches"}`));
        if (row.attempt_classified_reports < row.reports) section.append(el("p", `${fmt(row.reports - row.attempt_classified_reports)} report matches have not been checked for attempt wording.`, "threat-detail-note"));
        if (!row.examples.length) section.append(el("p", "No observations for this name match the selected chart measure. Choose another measure to inspect its sources.", "threat-detail-note"));
        for (const item of row.examples) {
          const source = el("article", "", "activity-evidence");
          source.append(link(item.title, item.url), el("p", `${item.kind} · ${date(item.timestamp)}`, "threat-detail-note")); section.append(source);
        }
        if (row.exampleCount > row.examples.length) section.append(el("p", `Showing the latest ${row.examples.length} of ${fmt(row.exampleCount)} matching observations.`, "threat-detail-note"));
        body.append(section);
      }
      count += 8;
      if (count < rows.length) { const next = button("Show more actor names", () => { next.remove(); more(); }); body.append(next); }
    }
    more(); dialog.showModal(); document.body.classList.add("activity-dialog-open"); find("detail-title").focus();
  }
  function highlight(segment) { find("tooltip").textContent = `${segment.name} · ${fmt(segment.value)} · ${percent(segment.percent)} of ${data.unit.toLocaleLowerCase()}`; }
  function chart() {
    const chart = find("chart"), legend = find("legend"); chart.replaceChildren(); legend.replaceChildren();
    find("chart-title").textContent = titles[data.measure];
    if (!data.available || !data.total) {
      chart.append(el("p", data.available ? "No matching actor observations in this window." : "Source coverage is not available for this measure yet.", "threat-empty"));
      find("tooltip").textContent = data.available ? "Try another reporting window or chart measure." : "Saved observations will appear when public source data arrive.";
      return;
    }
    const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 320 320"); svg.setAttribute("role", "group"); svg.setAttribute("aria-label", `${titles[data.measure]}, ${fmt(data.total)} observations. Use Tab to focus each slice and Enter to inspect sources.`);
    let angle = -Math.PI / 2;
    data.segments.forEach((segment, index) => {
      const colour = colours[index % colours.length], end = angle + segment.value / data.total * Math.PI * 2;
      const shape = document.createElementNS(ns, data.segments.length === 1 ? "circle" : "path");
      if (data.segments.length === 1) { shape.setAttribute("cx", "160"); shape.setAttribute("cy", "160"); shape.setAttribute("r", "140"); }
      else { const point = (a) => `${160 + 140 * Math.cos(a)},${160 + 140 * Math.sin(a)}`; shape.setAttribute("d", `M160,160 L${point(angle)} A140,140 0 ${end - angle > Math.PI ? 1 : 0},1 ${point(end)} Z`); }
      shape.setAttribute("fill", colour); shape.setAttribute("class", "activity-slice"); shape.setAttribute("role", "button"); shape.setAttribute("tabindex", "0");
      shape.setAttribute("aria-label", `${segment.name}: ${fmt(segment.value)}, ${percent(segment.percent)}. View public sources.`);
      const title = document.createElementNS(ns, "title"); title.textContent = `${segment.name}: ${fmt(segment.value)} (${percent(segment.percent)})`; shape.append(title);
      shape.addEventListener("pointerenter", () => highlight(segment)); shape.addEventListener("focus", () => highlight(segment));
      shape.addEventListener("click", () => openRows(segment.actorIds, segment.name, shape));
      shape.addEventListener("keydown", (event) => { if (["Enter", " "].includes(event.key)) { event.preventDefault(); openRows(segment.actorIds, segment.name, shape); } });
      svg.append(shape); angle = end;
      const item = button("", () => openRows(segment.actorIds, segment.name, item), "activity-legend-item");
      const swatch = el("span", "", "activity-swatch"); swatch.style.backgroundColor = colour; swatch.setAttribute("aria-hidden", "true");
      item.append(swatch, el("span", segment.name, "activity-legend-name"), el("strong", fmt(segment.value)), el("span", percent(segment.percent), "activity-share"));
      item.addEventListener("pointerenter", () => highlight(segment)); item.addEventListener("focus", () => highlight(segment)); legend.append(item);
    });
    chart.append(svg); find("tooltip").textContent = "Hover or focus a slice for its share. Select it for sources.";
  }
  function table() {
    const query = find("search").value.trim().toLocaleLowerCase();
    const rows = (data?.rows || []).filter((row) => row.name.toLocaleLowerCase().includes(query));
    const pages = Math.max(1, Math.ceil(rows.length / perPage)); page = Math.min(page, pages);
    const body = find("rows"); body.replaceChildren();
    for (const row of rows.slice((page - 1) * perPage, page * perPage)) {
      const tr = el("tr"), name = el("th"); name.scope = "row";
      const open = button(row.name, () => openRows([row.id], row.name, open), "activity-name"); name.append(open); tr.append(name);
      const newsKnown = !["unavailable", "loading"].includes(data.sources.reports.state);
      const attemptCount = newsKnown && (row.attempt_classified_reports || !row.reports) ? `${fmt(row.attempt_reports)}${row.attempt_classified_reports < row.reports ? " (partial)" : ""}` : "—";
      tr.append(el("td", fmt(data.sources.claims.state === "unavailable" || data.sources.claims.state === "loading" ? null : row.claims)), el("td", fmt(newsKnown ? row.reports : null)), el("td", attemptCount));
      body.append(tr);
    }
    if (!rows.length) { const tr = el("tr"), td = el("td", "No matching observed names."); td.colSpan = 4; tr.append(td); body.append(tr); }
    find("result").textContent = `${fmt(rows.length)} observed names · counts overlap when a report names several actors.`;
    find("page").textContent = `Page ${page} of ${pages}`; find("prev").disabled = page <= 1; find("next").disabled = page >= pages;
  }
  function render() {
    const counts = data.counts, claimKnown = !["loading", "unavailable"].includes(data.sources.claims.state), newsKnown = !["loading", "unavailable"].includes(data.sources.reports.state);
    find("metrics").replaceChildren(metric("Names in this chart", data.available ? data.observedActors : null, "Dated public observations"), metric("Public claim posts", claimKnown ? counts.claimPosts : null, "Operator claims · unverified"), metric("Attempt-related reports", newsKnown && (!counts.publicReports || counts.reportsCheckedForAttemptLanguage) ? counts.attemptRelatedReports : null, counts.reportsWithoutAttemptClassification ? "Report count · partial classification" : "Report count · wording matches"), metric("Actual attack attempts", null, "Not measured by these sources"));
    const source = data.sources[data.measure === "claims" ? "claims" : "reports"];
    find("status").textContent = `${data.updating ? "Checking public sources · " : ""}${data.available ? "Showing collected observations" : "Awaiting source coverage"} · ${stateLabel(source.state)} · checked ${date(data.checkedAt)}`;
    find("window").textContent = `Rolling window: ${date(data.windowStart)} → ${date(data.windowEnd)}. Publication / discovery dates; source history may cover only part of this window.`;
    find("chart-note").textContent = data.measure === "claims" ? "Share of collected claim posts. The largest seven names are shown separately; remaining names are grouped. Claims do not confirm incidents." : `Share of actor–report name matches. A report may contribute more than one name. Select a slice to review sources.${data.measure === "attempt_reports" && counts.reportsWithoutAttemptClassification ? ` ${fmt(counts.reportsWithoutAttemptClassification)} older reports remain unclassified.` : ""}`;
    find("coverage").textContent = `${fmt(counts.publicReports)} collected reports; ${fmt(counts.reportsWithoutActorNames)} have no matched actor name. Attempt wording checked in ${fmt(counts.reportsCheckedForAttemptLanguage)} reports; ${fmt(counts.reportsWithoutAttemptClassification)} older records remain unclassified. ${fmt(counts.attemptRelatedReportsWithoutNames)} attempt-related reports have no matched actor name and are outside the pie.`;
    find("sources").textContent = `Claims: ${stateLabel(data.sources.claims.state)} · collected ${date(data.sources.claims.fetchedAt)}. Reports: ${stateLabel(data.sources.reports.state)} · collected ${date(data.sources.reports.fetchedAt)}. ${data.warnings?.length ? "Some public sources could not refresh; saved observations are retained. See source status in the trackers below." : "Public feeds are checked about every 15 minutes; this chart reloads every minute while visible."}`;
    chart(); table();
  }
  async function load(clear = false) {
    const current = ++request; controller?.abort(); controller = new AbortController(); clearTimeout(timer);
    if (clear) { data = null; page = 1; find("chart").replaceChildren(el("p", "Loading selected observations…", "threat-empty")); find("legend").replaceChildren(); find("metrics").replaceChildren(); find("rows").replaceChildren(); find("tooltip").textContent = ""; }
    find("status").textContent = "Loading public actor observations…"; find("refresh").disabled = true; root.setAttribute("aria-busy", "true");
    try {
      const params = new URLSearchParams({ days: find("days").value, measure: find("measure").value });
      const response = await fetch(`/api/threat-actor-activity?${params}`, { cache: "no-store", signal: controller.signal });
      if (!response.ok) throw new Error("Source observations are unavailable.");
      const result = await response.json(); if (current !== request) return;
      data = result; render();
    } catch (error) {
      if (current !== request || error.name === "AbortError") return;
      find("status").textContent = data ? `Chart refresh failed; retaining the saved view checked ${date(data.checkedAt)}.` : "Public activity is unavailable. Select Update chart to try again.";
      if (!data) { find("chart").replaceChildren(el("p", "Source observations unavailable.", "threat-empty")); find("legend").replaceChildren(); }
    } finally {
      if (current === request) { root.removeAttribute("aria-busy"); find("refresh").disabled = false; timer = setTimeout(() => { if (!document.hidden) load(); }, data?.updating ? 10000 : 60000); }
    }
  }
  for (const name of ["days", "measure"]) find(name).addEventListener("change", () => load(true));
  find("refresh").addEventListener("click", () => load());
  find("search").addEventListener("input", () => { page = 1; table(); });
  find("prev").addEventListener("click", () => { page--; table(); }); find("next").addEventListener("click", () => { page++; table(); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });
  load();
})();
