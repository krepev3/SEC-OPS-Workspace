"use strict";

(() => {
  const section = document.querySelector("[data-intelligence]");
  if (!section) return;
  const find = (name) => section.querySelector(`[data-intel-${name}]`);
  const cards = [...section.querySelectorAll("[data-intel-card]")];
  const tabs = [...section.querySelectorAll("[data-intel-tab]")];
  const monthInput = find("month");
  const refreshButton = find("refresh");
  const details = section.querySelector("#intel-details");
  const pageSize = 12;
  const dateFormat = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  const monthFormat = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", month: "long", year: "numeric" });
  const states = { ready: ["ok", "Updated"], partial: ["warning", "Partial"], stale: ["warning", "Stale"], loading: ["unknown", "Updating"], unavailable: ["unknown", "Unavailable"] };
  let payload = null;
  let active = "kev";
  let selectedMonth = "";
  let page = 0;
  let busy = false;
  let pending = false;
  let timer;
  let failed = false;
  let dialogOpener = null;
  let backdropPressed = false;

  const monthLabel = (month) => monthFormat.format(new Date(`${month}-01T12:00:00+08:00`));
  const localMonth = () => new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "2-digit" }).format(new Date());
  const dateLabel = (value) => value ? `${dateFormat.format(new Date(value))} MYT` : "Not yet fetched";
  const text = (tag, value, className = "") => {
    const node = document.createElement(tag);
    node.textContent = value;
    if (className) node.className = className;
    return node;
  };
  function link(label, url) {
    const node = text("a", label);
    try {
      const target = new URL(url);
      if (!["https:", "http:"].includes(target.protocol) || target.username || target.password) return text("span", label);
      node.href = target.href;
      node.target = "_blank";
      node.rel = "noopener noreferrer";
    } catch { return text("span", label); }
    return node;
  }
  function badge(label, kind) { return text("span", label, `intel-badge intel-badge--${kind}`); }

  function collectionState(kind) {
    const sources = payload?.sources.filter((source) => source.kind === kind) || [];
    return !sources.length ? "unavailable" : sources.every((source) => source.state === "ready") ? "ready" : sources.some((source) => source.state === "loading") ? "loading" : sources.some((source) => ["ready", "partial"].includes(source.state)) ? "partial" : sources.some((source) => source.state === "stale") ? "stale" : "unavailable";
  }

  const priorityFresh = (kind) => !failed && ["ready", "partial"].includes(collectionState(kind));
  const publisherCritical = (item) => /^critical$/i.test(String(item.severity || "").trim());
  const advisoryFresh = (item) => !failed && payload.sources.some((source) => source.kind === "advisories" && source.name === item.source && ["ready", "partial"].includes(source.state));
  function matchedBadge(kind, label) { return badge(label + (priorityFresh(kind) ? "" : " · cached"), priorityFresh(kind) ? kind === "kev" ? "kev" : "critical" : "review"); }

  function renderPriorityNotice() {
    const notice = find("priority-notice");
    const kev = payload?.counts?.kev === null || !payload ? null : productRows("kev").length;
    const critical = payload?.counts?.critical === null || !payload ? null : productRows("critical").length;
    const vendorCritical = payload ? productRows("advisories").filter(publisherCritical) : [];
    const freshVendorCritical = vendorCritical.filter(advisoryFresh).length;
    const urgent = (kev > 0 && priorityFresh("kev")) || (critical > 0 && priorityFresh("critical")) || freshVendorCritical > 0;
    const cached = (kev > 0 || critical > 0 || vendorCritical.length > 0) && !urgent;
    const pending = kev === null || critical === null || payload?.counts?.advisories === null;
    const level = urgent ? "urgent" : cached || pending || failed ? "review" : "neutral";
    const title = urgent ? "Priority findings in the selected view" : cached ? "Cached priority findings · review source freshness" : pending || failed ? "Priority coverage is incomplete" : "No matching priority entries in the fetched data";
    const summary = payload ? `${monthLabel(payload.month)}${find("product").value.trim() ? ` · ${find("product").value.trim()}` : ""} · ${kev === null ? "KEV pending" : `${kev} KEV additions`} · ${critical === null ? "Critical CVEs pending" : `${critical} critical CVEs`} · ${payload.counts.advisories === null ? "Vendor ratings pending" : `${vendorCritical.length} publisher-critical ratings`}` : "Monthly sources are unavailable. Use Refresh sources and review source coverage.";
    notice.dataset.importance = level;
    notice.replaceChildren(text("strong", title), text("p", summary), text("small", "Counts follow the month and product filter. Published priority does not establish which of your assets are affected."));
    const navigation = document.querySelector("[data-vi-monthly-status]");
    if (navigation) { navigation.textContent = payload ? summary : "Monthly sources unavailable"; navigation.dataset.importance = level; }
  }

  function normalizeProduct(value) {
    return String(value).normalize("NFKC").toLowerCase().replaceAll("_", " ").replaceAll("·", " ")
      .replaceAll("-", " ").replaceAll("/", " ").replaceAll(".", " ").replace(/\s+/g, " ").trim();
  }

  function productRows(kind) {
    const query = normalizeProduct(find("product").value);
    const alias = Object.entries(payload?.productAliases || {}).find(([name]) => normalizeProduct(name) === query);
    const queries = alias ? alias[1].map(normalizeProduct) : [query];
    return (payload?.[kind] || []).filter((item) => !query || (item.products || []).some((label) => {
      const name = normalizeProduct(label);
      return queries.some((target) => name.includes(target) || name.replaceAll(" ", "").includes(target.replaceAll(" ", "")));
    }));
  }

  function renderProductOptions() {
    find("products").replaceChildren(...(payload?.productOptions || []).map((label) => {
      const option = document.createElement("option");
      option.value = label;
      return option;
    }));
  }

  function renderProductStatus() {
    const query = normalizeProduct(find("product").value);
    find("product-clear").disabled = !find("product").value;
    const unmapped = (payload?.critical || []).filter((item) => !item.products?.length).length;
    find("product-matches").textContent = query
      ? `Product filter: ${find("product").value.trim()}.${payload?.productMetadataPending ? " Product details are refreshing." : unmapped ? ` ${unmapped} critical CVEs have no product details and are excluded from filtered results.` : ""}`
      : "Showing all products.";
  }

  function setActive(kind, opener = null) {
    active = kind;
    page = 0;
    for (const card of cards) card.setAttribute("aria-expanded", String(card.dataset.intelCard === kind));
    for (const tab of tabs) {
      const current = tab.dataset.intelTab === kind;
      tab.setAttribute("aria-selected", String(current));
      tab.tabIndex = current ? 0 : -1;
    }
    section.querySelector("#intel-results").setAttribute("aria-labelledby", `intel-tab-${kind}`);
    find("search").value = "";
    renderRows();
    find("dialog-body").scrollTop = 0;
    if (!details.open) {
      dialogOpener = opener || document.activeElement;
      details.showModal();
      document.body.classList.add("intel-dialog-open");
    }
  }

  function renderRows() {
    const headers = { kev: ["CVE / affected product", "Added", "CISA action date", "Ransomware use"], critical: ["CVE / description", "CVSS score", "Published", "KEV listing"], news: ["Headline", "Publisher", "Published", "CVE references"], advisories: ["Advisory / source", "Products referenced", "Publication / update", "Publisher rating / CVEs"] };
    const head = document.createElement("tr");
    headers[active].forEach((value) => { const cell = text("th", value); cell.scope = "col"; head.append(cell); });
    find("head").replaceChildren(head);
    const names = { kev: "CISA KEV additions", critical: "NVD critical CVEs", news: "Related security news", advisories: "Vendor advisories and official distro updates" };
    find("caption").textContent = `${names[active]} · ${payload ? monthLabel(payload.month) : "Loading"}`;
    find("dialog-title").textContent = names[active];
    find("dialog-scope").textContent = `${payload ? monthLabel(payload.month) : "Monthly sources loading"} · ${find("product").value.trim() || "All products"} · Month and product filters follow the page.`;
    const note = { kev: "Catalogue addition dates define this view. CISA action dates are shown as reference dates.", critical: "CVEs published in the selected month with a CVSS v3/v4 score of 9.0–10.0. The score's publishing authority is shown.", news: "Headlines link to the original publisher. CVE tags show exact identifier matches; reported criticality may await NVD confirmation. RSS history is partial.", advisories: "Published or updated in the selected month, including all publisher severities. Microsoft data comes from PatchLens. Linux entries come from distro sources; Kali entries are official announcements. Product references do not confirm installed-version applicability. RSS history is limited." };
    find("note").textContent = note[active] + (active === "critical" && payload && !payload.nvdComplete ? " NVD results are still loading or incomplete." : "");
    const filter = find("search").value.toLowerCase().trim();
    const allRows = productRows(active).filter((item) => [item.cve, item.vendor, item.product, item.title, item.description, item.source, item.severity, ...(item.cves || []), ...(item.products || [])].filter(Boolean).join(" ").toLowerCase().includes(filter));
    page = Math.max(0, Math.min(page, Math.ceil(allRows.length / pageSize) - 1));
    const visible = allRows.slice(page * pageSize, (page + 1) * pageSize);
    find("body").replaceChildren();
    for (const item of visible) {
      const row = document.createElement("tr");
      row.dataset.importance = "neutral";
      const cells = Array.from({ length: 4 }, () => document.createElement("td"));
      if (active === "kev") {
        row.dataset.importance = priorityFresh("kev") ? "urgent" : "review";
        cells[0].append(link(item.cve, item.url), text("small", `${item.vendor} · ${item.product}`));
        cells[0].append(matchedBadge("kev", "Known exploited"));
        const more = document.createElement("details");
        more.className = "intel-entry-details";
        more.append(text("summary", "Description and action"), text("p", item.title), text("p", item.action));
        cells[0].append(more);
        cells[1].textContent = item.added;
        cells[2].textContent = item.due || "Not supplied";
        cells[3].append(item.ransomware === "Known" ? matchedBadge("kev", "Known ransomware use") : badge(item.ransomware, "neutral"));
      } else if (active === "critical") {
        row.dataset.importance = priorityFresh("critical") ? "urgent" : "review";
        cells[0].append(link(item.cve, item.url));
        if (item.products?.length) {
          const names = item.products.slice(0, 3).join("; ") + (item.products.length > 3 ? ` (+${item.products.length - 3} more)` : "");
          cells[0].append(text("small", names, "intel-product-names"));
        }
        cells[0].append(text("small", item.description));
        cells[1].append(matchedBadge("critical", Number(item.score).toFixed(1)), text("small", `CVSS ${item.scoreVersion}`), text("small", item.scoreSource));
        cells[2].textContent = dateLabel(item.published);
        cells[3].append(item.kev === true ? matchedBadge("kev", "CISA KEV") : text("span", item.kev === null ? "KEV source unavailable" : "Not in fetched catalogue"));
      } else if (active === "advisories") {
        const urgent = (publisherCritical(item) && advisoryFresh(item)) || (item.kevMatches?.length && priorityFresh("kev")) || (item.criticalMatches?.length && priorityFresh("critical"));
        row.dataset.importance = urgent ? "urgent" : publisherCritical(item) ? "review" : "neutral";
        cells[0].append(link(item.title, item.url), text("small", item.source));
        if (item.vendorUrl) cells[0].append(link("Vendor advisory ↗", item.vendorUrl));
        if (item.kind === "announcement") cells[0].append(badge("Distro announcement", "neutral"));
        else if (item.kind === "aggregator") cells[0].append(badge("PatchLens · MSRC data", "neutral"));
        if (item.kevMatches?.length) cells[0].append(matchedBadge("kev", "CISA KEV match"));
        if (item.criticalMatches?.length) cells[0].append(matchedBadge("critical", "NVD critical match"));
        cells[1].textContent = (item.products || []).slice(0, 5).join("; ") + (item.products?.length > 5 ? ` (+${item.products.length - 5} more)` : "");
        cells[2].append(text("span", item.published));
        if (item.updated) cells[2].append(text("small", `Updated ${item.updated}`));
        cells[3].append(badge(item.severity + (publisherCritical(item) && !advisoryFresh(item) ? " · cached" : ""), publisherCritical(item) ? advisoryFresh(item) ? "critical" : "review" : "neutral"));
        if (item.score !== null) cells[3].append(text("small", `Publisher CVSS ${Number(item.score).toFixed(1)}`));
        const references = document.createElement("div");
        for (const cve of item.cves.slice(0, 8)) references.append(link(cve, `https://nvd.nist.gov/vuln/detail/${cve}`), document.createTextNode(" "));
        if (item.cves.length > 8) references.append(text("small", `+${item.cves.length - 8} CVEs in the source advisory`));
        if (!item.cves.length) references.append(text("small", "No CVE identifiers supplied in feed"));
        cells[3].append(references);
      } else {
        row.dataset.importance = (item.kevMatches.length && priorityFresh("kev")) || (item.criticalMatches.length && priorityFresh("critical")) ? "urgent" : "neutral";
        cells[0].append(link(item.title, item.url));
        const tags = document.createElement("div");
        tags.className = "intel-story-tags";
        if (item.kevMatches.length) tags.append(matchedBadge("kev", "CISA KEV match"));
        if (item.criticalMatches.length) tags.append(matchedBadge("critical", "NVD critical match"));
        if (item.reportedCritical && !item.criticalMatches.length) tags.append(badge("Reported critical", "neutral"));
        if (item.reportedKEV && !item.kevMatches.length) tags.append(badge("KEV coverage", "neutral"));
        cells[0].append(tags);
        cells[1].textContent = item.source;
        cells[2].textContent = dateLabel(item.published);
        if (!item.cves.length) cells[3].textContent = "No CVE identifier in feed";
        for (const cve of item.cves) cells[3].append(link(cve, `https://nvd.nist.gov/vuln/detail/${cve}`), document.createTextNode(" "));
      }
      row.append(...cells);
      find("body").append(row);
    }
    const available = payload?.counts?.[active] !== null && payload !== null;
    find("empty").hidden = visible.length > 0;
    find("empty").textContent = !available ? "Waiting for this source. Close this popup and check Sources and coverage on the page for its status." : filter || normalizeProduct(find("product").value) ? `No matching entries in ${monthLabel(payload.month)}. Try another search, or close this popup to change the month or product and review source coverage.` : active === "news" ? "No related headlines are saved for this month. RSS feeds provide limited history." : "No entries in the fetched data for this month.";
    find("page-label").textContent = allRows.length ? `${page * pageSize + 1}–${Math.min((page + 1) * pageSize, allRows.length)} of ${allRows.length}` : "0 entries shown";
    find("previous").disabled = page === 0;
    find("next").disabled = (page + 1) * pageSize >= allRows.length;
  }

  function render() {
    renderProductStatus();
    if (!payload) return;
    monthInput.replaceChildren(new Option(`Current month · ${monthLabel(payload.currentMonth)}`, ""), ...payload.months.map((month) => new Option(monthLabel(month), month)));
    monthInput.value = selectedMonth;
    for (const card of cards) {
      const kind = card.dataset.intelCard;
      const sourceState = collectionState(kind);
      const [state, label] = failed ? ["unknown", "Stale"] : states[sourceState];
      card.dataset.state = state;
      card.querySelector("[data-intel-state]").textContent = label;
      const matching = productRows(kind).length;
      const priority = card.querySelector("[data-intel-priority]");
      card.dataset.importance = payload.counts[kind] !== null && matching > 0 && ["kev", "critical"].includes(kind) ? priorityFresh(kind) ? "urgent" : "review" : "neutral";
      priority.dataset.importance = card.dataset.importance;
      priority.textContent = payload.counts[kind] === null ? "Waiting for source data" : kind === "kev" ? matching ? (priorityFresh(kind) ? "Known exploitation · prioritize review" : "Cached KEV entries · check freshness") : "No matching additions in fetched data" : kind === "critical" ? matching ? (priorityFresh(kind) ? "Critical severity · CVSS 9.0–10.0" : "Cached critical entries · check freshness") : "No matching critical CVEs in fetched data" : kind === "news" ? "Related reporting · verify source claims" : "All publisher severities";
      if (kind === "advisories") {
        const critical = productRows(kind).filter(publisherCritical);
        const fresh = critical.filter(advisoryFresh).length;
        priority.textContent = fresh ? `${fresh} publisher-critical advisories` : critical.length ? `${critical.length} cached critical ratings` : "All publisher severities";
        priority.dataset.importance = fresh ? "urgent" : critical.length ? "review" : "neutral";
      }
      card.querySelector("[data-intel-count]").textContent = payload.counts[kind] === null ? "—" : String(matching);
      const descriptions = { kev: `Added in ${monthLabel(payload.month)}`, critical: `Published in ${monthLabel(payload.month)} · CVSS 9.0–10.0`, news: `Saved RSS coverage · ${monthLabel(payload.month)}`, advisories: `Published or updated · ${monthLabel(payload.month)} · all source severities` };
      card.querySelector("[data-intel-description]").textContent = normalizeProduct(find("product").value) && payload.counts[kind] !== null
        ? `${matching} of ${payload.counts[kind]} ${kind === "news" ? "headlines" : "entries"} · ${monthLabel(payload.month)}` : descriptions[kind];
    }
    find("sources").replaceChildren();
    for (const source of payload.sources) {
      const item = document.createElement("li");
      item.dataset.state = source.state;
      item.append(link(source.name, source.url), text("span", ` ${states[source.state]?.[1] || "Unknown"}${source.updating ? " · refreshing" : ""}`), text("small", `Last successful update: ${dateLabel(source.fetchedAt)}`));
      for (const message of source.messages || []) item.append(text("small", message));
      find("sources").append(item);
    }
    find("notes").replaceChildren(...payload.notes.map((note) => text("p", note)));
    const missing = payload.sources.filter((source) => source.state !== "ready").length;
    find("status").textContent = failed ? "Status update failed · Previous readings are shown · Retrying shortly" : payload.updating ? "Updating intelligence sources… Counts appear as each source finishes." : `${monthLabel(payload.month)} · ${missing ? "Some sources are incomplete or unavailable" : "All sources updated"} · Last checked ${dateLabel(payload.checkedAt)}`;
    section.dataset.state = failed || missing ? "partial" : "ready";
    renderPriorityNotice();
    renderRows();
  }

  async function load(force = false) {
    if (document.hidden) return;
    if (busy) { pending = true; return; }
    busy = true;
    window.clearTimeout(timer);
    refreshButton.disabled = true;
    const requestedMonth = selectedMonth;
    const parameters = new URLSearchParams();
    if (selectedMonth) parameters.set("month", selectedMonth);
    if (force) parameters.set("refresh", "1");
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`/api/intelligence?${parameters}`, { credentials: "same-origin", cache: "no-store", signal: controller.signal });
      if (!response.ok) throw new Error("Intelligence unavailable");
      const incoming = await response.json();
      if (!incoming.counts || !Array.isArray(incoming.sources) || !Array.isArray(incoming.months) || !["kev", "critical", "news", "advisories"].every((kind) => Array.isArray(incoming[kind]))) throw new Error("Invalid intelligence response");
      if (selectedMonth !== requestedMonth) { pending = true; return; }
      payload = incoming;
      failed = false;
      renderProductOptions();
      render();
    } catch {
      if (selectedMonth !== requestedMonth) { pending = true; return; }
      failed = true;
      if (payload && payload.month === (selectedMonth || localMonth())) render();
      else {
        payload = null;
        renderProductOptions();
        renderProductStatus();
        find("status").textContent = "Intelligence sources unavailable · Use Refresh intel to retry";
        for (const card of cards) {
          card.dataset.state = "unknown";
          card.querySelector("[data-intel-state]").textContent = "Unavailable";
          card.querySelector("[data-intel-count]").textContent = "—";
          card.dataset.importance = "neutral";
          const priority = card.querySelector("[data-intel-priority]");
          priority.dataset.importance = "neutral";
          priority.textContent = "Priority data unavailable";
        }
        find("sources").replaceChildren();
        renderRows();
        section.dataset.state = "unavailable";
        renderPriorityNotice();
      }
    } finally {
      window.clearTimeout(timeout);
      busy = false;
      refreshButton.disabled = false;
      if (pending) { pending = false; void load(); }
      else if (!document.hidden) timer = window.setTimeout(load, failed || payload?.updating ? 10000 : 300000);
    }
  }

  cards.forEach((card) => {
    card.setAttribute("aria-haspopup", "dialog");
    card.addEventListener("click", () => setActive(card.dataset.intelCard, card));
  });
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => setActive(tab.dataset.intelTab));
    tab.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      const next = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (index + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
      setActive(tabs[next].dataset.intelTab);
      tabs[next].focus();
    });
  });
  find("close").addEventListener("click", () => details.close());
  details.addEventListener("close", () => {
    document.body.classList.remove("intel-dialog-open");
    cards.forEach((card) => card.setAttribute("aria-expanded", "false"));
    backdropPressed = false;
    if (dialogOpener?.isConnected) dialogOpener.focus({ preventScroll: true });
    dialogOpener = null;
  });
  const outsideDialog = (event) => {
    const bounds = details.getBoundingClientRect();
    return event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom;
  };
  details.addEventListener("pointerdown", (event) => { backdropPressed = event.target === details && outsideDialog(event); });
  details.addEventListener("click", (event) => {
    if (backdropPressed && event.target === details && outsideDialog(event)) details.close();
    backdropPressed = false;
  });
  find("search").addEventListener("input", () => { page = 0; renderRows(); });
  find("product").addEventListener("input", () => { page = 0; render(); });
  find("product-clear").addEventListener("click", () => { find("product").value = ""; page = 0; render(); find("product").focus(); });
  find("previous").addEventListener("click", () => { page--; renderRows(); });
  find("next").addEventListener("click", () => { page++; renderRows(); });
  monthInput.addEventListener("change", () => { selectedMonth = monthInput.value; page = 0; void load(); });
  refreshButton.addEventListener("click", () => void load(true));
  document.addEventListener("visibilitychange", () => { window.clearTimeout(timer); if (!document.hidden) void load(); });
  window.setInterval(() => { if (!selectedMonth && payload && localMonth() !== payload.month) void load(); }, 60000);
  void load();
})();
