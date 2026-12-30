"use strict";
(() => {
  const root = document.querySelector("[data-headline-root]"); if (!root) return;
  const find = (name) => document.querySelector(`[data-headline-${name}]`), dialog = find("dialog");
  const el = (tag, text = "", cls = "") => { const node = document.createElement(tag); node.textContent = text; node.className = cls; return node; };
  const button = (text, action, cls = "portal-button") => { const node = el("button", text, cls); node.type = "button"; node.addEventListener("click", action); return node; };
  const link = (text, value) => { const node = el("a", text, "text-link"); try { const url = new URL(value); if (["http:", "https:"].includes(url.protocol) && !url.username && !url.password) { node.href = url.href; node.target = "_blank"; node.rel = "noopener noreferrer"; } } catch { /* Keep an unresolved source as text. */ } return node; };
  const date = (value) => { const parsed = new Date(value || ""); return Number.isFinite(parsed.getTime()) ? new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }).format(parsed) + " MYT" : "Not supplied"; };
  let data = null, current = "", page = 1, filter = "all", timer = null, controller = null, generation = 0, opener = null;
  const pageSize = 6;
  function cveLink(id) { const node = el("a", id, "headline-cve-link"); node.href = `/vulnerability-intelligence.html?cve=${encodeURIComponent(id)}#cve-lookup`; if (document.querySelector("[data-cve-input]")) node.addEventListener("click", (event) => { event.preventDefault(); dialog.close(); document.querySelector("[data-cve-input]").value = id; document.querySelector("[data-cve-open]").click(); document.querySelector("[data-cve-form]").requestSubmit(); }); return node; }
  function stop() { generation++; clearTimeout(timer); controller?.abort(); }
  function open(value) {
    const query = value.trim(), field = dialog.open ? find("dialog-query") : find("query"); if (query.length < 2) { field.setCustomValidity("Enter at least two characters."); field.reportValidity(); return; }
    if (!dialog.open) opener = document.activeElement;
    stop(); current = query; data = null; page = 1; filter = "all"; find("dialog-query").value = query; find("query").value = query; find("title").textContent = `Intelligence search · ${query}`;
    find("results").replaceChildren(el("p", "Searching collected public intelligence and checking external sources…", "headline-empty")); find("metrics").replaceChildren(); find("summary").textContent = ""; find("products").replaceChildren(); find("sources").replaceChildren(); find("index").textContent = ""; find("result-count").textContent = ""; find("notice").textContent = ""; find("page").textContent = ""; find("prev").disabled = true; find("next").disabled = true;
    if (!dialog.open) dialog.showModal(); document.body.classList.add("headline-dialog-open"); find("title").focus(); void load();
  }
  function renderRows() {
    if (!data) return;
    for (const node of document.querySelectorAll("[data-headline-filter]")) node.setAttribute("aria-pressed", String(node.dataset.headlineFilter === filter));
    const selected = data.results.filter((row) => filter === "all" || (filter === "kev" ? row.kind === "cve" && row.kev : row.kind === filter));
    const pages = Math.max(1, Math.ceil(selected.length / pageSize)); page = Math.max(1, Math.min(page, pages)); const list = find("results"); list.replaceChildren();
    for (const row of selected.slice((page - 1) * pageSize, page * pageSize)) {
      const card = el("article", "", "headline-result"); card.dataset.headlineResult = row.kind; card.dataset.urgent = String(Boolean(row.urgent));
      const meta = el("div", "", "headline-result-meta"); meta.append(el("span", row.kind === "cve" ? "CVE record" : row.kind === "advisory" ? "Vendor advisory" : "Public headline"), el("span", row.source)); card.append(meta, el("h3", row.title));
      if (row.kind === "cve") {
        const badges = el("div", "", "headline-badges");
        if (row.kev) badges.append(el("span", `CISA KEV · added ${row.kev.dateAdded}`, "headline-badge headline-badge--urgent"));
        else badges.append(el("span", row.kevStatus === "unavailable" ? "KEV coverage unavailable" : "Not listed in collected KEV catalogue", "headline-badge"));
        if (typeof row.score === "number") badges.append(el("span", `Highest published CVSS ${row.score}`, "headline-badge"));
        if (row.recordStatus) badges.append(el("span", row.recordStatus, "headline-badge")); card.append(badges);
        card.append(el("p", row.description || "Authoritative details are being collected. Open CVE lookup for full source records."));
        if (row.products?.length) { const products = el("details", "", "headline-record-products"); products.append(el("summary", `Products named in source records (${row.products.length} shown)`), el("p", row.products.join(" · "), "headline-help")); card.append(products); }
        if (row.ratings?.length) card.append(el("p", row.ratings.map((rating) => `${rating.authority}: ${rating.score}`).join(" · "), "headline-help"));
        if (row.evidence?.length) { const evidence = document.createElement("details"); evidence.className = "headline-evidence"; evidence.append(el("summary", "Why this CVE is linked")); for (const source of row.evidence) { const line = el("p"); line.append(link(`${source.title} · ${source.source}`, source.url)); evidence.append(line); } card.append(evidence); }
      } else {
        if (row.published) card.append(el("p", `Published ${date(row.published)}`, "headline-help"));
        if (row.kevMatches?.length) card.append(el("p", `Mentions collected KEV entries: ${row.kevMatches.join(", ")}`, "headline-kev-note"));
        if (row.severity) card.append(el("p", `Publisher severity: ${row.severity}`, "headline-help"));
      }
      card.append(el("p", row.matchReason, "headline-match"));
      const cves = el("div", "", "headline-cves"); for (const id of (row.kind === "cve" ? [row.cve] : row.matchedCves || row.cves || []).slice(0,8)) cves.append(cveLink(id)); if (cves.childNodes.length) card.append(cves);
      const sources = el("div", "", "headline-source-links"); for (const source of row.links || []) sources.append(link(source.label, source.url)); if (!sources.childNodes.length && row.url) sources.append(link("Open public record", row.url)); card.append(sources); list.append(card);
    }
    if (!selected.length) list.append(el("p", data.updating ? "No matching records collected yet. Public sources are still being checked…" : "No matching records were returned by the available sources. Try a different phrase or review source coverage below.", "headline-empty"));
    find("result-count").textContent = `${selected.length.toLocaleString()} ${filter === "all" ? "consolidated records" : "matching records"} · Repeated publisher headlines are merged`;
    find("page").textContent = `Page ${page} of ${pages}`; find("prev").disabled = page <= 1; find("next").disabled = page >= pages;
  }
  function render() {
    const counts = data.counts; const metric = (label, value) => { const box = el("div"); box.append(el("strong", value.toLocaleString()), el("span", label)); return box; };
    find("metrics").replaceChildren(metric("News headlines", counts.news), metric("Related CVEs", counts.cves), metric("KEV matches", counts.kev), metric("Vendor advisories", counts.advisories));
    const collecting = data.updating ? `Checking ${data.phase === "cve-records" ? "CVE source records" : data.phase === "waiting" ? "public sources when a collection slot is available" : "public headlines and CVE matches"}… ` : "Search complete. ";
    const gaps = data.sources.some((source) => ["unavailable", "cached"].includes(source.state));
    find("status").textContent = `${collecting}${gaps ? "Some sources are unavailable or using saved results. " : ""}Checked ${date(data.checkedAt)}`;
    find("summary").textContent = `${counts.news} public headline${counts.news === 1 ? "" : "s"}, ${counts.cves} related CVE identifier${counts.cves === 1 ? "" : "s"} and ${counts.advisories} vendor ${counts.advisories === 1 ? "advisory" : "advisories"}${data.updating ? " collected so far" : " consolidated"}. ${counts.kev ? `${counts.kev} CVE${counts.kev === 1 ? " is" : "s are"} present in the collected CISA KEV catalogue.` : "KEV status follows the collected catalogue shown below."}`;
    const products = find("products"); products.replaceChildren();
    if (data.cves.length) { products.append(el("span", "Linked CVE identifiers:", "headline-help")); for (const id of data.cves.slice(0,12)) products.append(cveLink(id)); }
    if (data.products.length) { const details = el("details", "", "headline-product-details"), tags = el("div"); details.append(el("summary", `Technologies named in linked CVE records (${data.products.length})`)); for (const product of data.products) tags.append(el("span", product, "headline-product")); details.append(tags); products.append(details); }
    const sources = find("sources"); sources.replaceChildren();
    for (const source of data.sources) { const row = el("p"); row.append(link(source.name, source.url), el("span", ` · ${source.state} · Collected ${date(source.fetchedAt)}${typeof source.total === "number" ? ` · ${source.returned} of ${source.total.toLocaleString()} keyword matches returned` : ""}`)); sources.append(row); }
    find("index").textContent = `Collected public index as of ${date(data.coverage.indexedAt)}: ${data.coverage.newsIndexed} news records, ${data.coverage.advisoriesIndexed} advisory records, ${data.coverage.cveRecordsIndexed} cached CVE records. Initial history depends on collected feeds and monthly archives. Exact CVE enrichment: ${data.enrichment.requested.length} requested from ${data.enrichment.discovered} discovered identifiers.`;
    find("notice").textContent = data.notice;
    const archive = document.createElement("details"); archive.append(el("summary", "Collected source timestamps")); for (const source of data.coverage.collectedSources) archive.append(el("p", `${source.name} · ${date(source.fetchedAt)} · ${source.state}`)); sources.append(archive);
    renderRows();
  }
  async function load(refresh = false) {
    const version = ++generation; controller?.abort(); controller = new AbortController(); clearTimeout(timer);
    try {
      const response = await fetch("/api/intelligence-search", { method: "POST", credentials: "same-origin", cache: "no-store", signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]), headers: { "Content-Type": "application/json", "X-SECOPS-Action": "intelligence-search" }, body: JSON.stringify({ query: current, refresh }) });
      const payload = await response.json(); if (version !== generation) return; if (!response.ok) throw new Error(payload.message || "Public intelligence search is unavailable."); data = payload; render();
    } catch (error) { if (version !== generation || error.name === "AbortError") return; find("status").textContent = data ? "Search refresh failed. Showing the last collected results; select Refresh sources to retry." : error.message || "Search unavailable. Try again."; }
    finally { if (version === generation && dialog.open && data?.updating) timer = setTimeout(() => { if (!document.hidden) void load(); }, 2500); }
  }
  find("launch-form").addEventListener("submit", (event) => { event.preventDefault(); find("query").setCustomValidity(""); open(find("query").value); }); find("query").addEventListener("input", () => find("query").setCustomValidity(""));
  find("dialog-query").addEventListener("input", () => find("dialog-query").setCustomValidity("")); find("form").addEventListener("submit", (event) => { event.preventDefault(); open(find("dialog-query").value); }); find("refresh").addEventListener("click", () => void load(true));
  for (const node of document.querySelectorAll("[data-headline-filter]")) node.addEventListener("click", () => { filter = node.dataset.headlineFilter; page = 1; renderRows(); });
  find("prev").addEventListener("click", () => { page--; renderRows(); find("results").scrollIntoView({ block:"start" }); }); find("next").addEventListener("click", () => { page++; renderRows(); find("results").scrollIntoView({ block:"start" }); });
  find("close").addEventListener("click", () => dialog.close()); dialog.addEventListener("close", () => { stop(); document.body.classList.remove("headline-dialog-open"); if (!document.querySelector("dialog[open]")) (opener?.isConnected ? opener : find("query")).focus(); });
  dialog.addEventListener("click", (event) => { if (event.target === dialog) { const box = dialog.getBoundingClientRect(); if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) dialog.close(); } });
  document.addEventListener("visibilitychange", () => { if (!document.hidden && dialog.open && data?.updating) void load(); });
})();
