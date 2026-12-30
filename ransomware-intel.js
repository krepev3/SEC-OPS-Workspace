"use strict";
(() => {
  if (!document.querySelector("[data-ransom-root]")) return;
  const find = (name) => document.querySelector(`[data-ransom-${name}]`);
  const dialog = find("dialog"), body = find("detail-body"), title = find("detail-title");
  let data = null, loading = false, timer = null, tab = "groups", page = 1, claimPage = 1, opener = null, openedId = null;
  const perPage = 8;
  const el = (tag, text = "", className = "") => { const node = document.createElement(tag); node.textContent = text; node.className = className; return node; };
  const button = (text, action, className = "portal-button") => { const node = el("button", text, className); node.type = "button"; node.addEventListener("click", action); return node; };
  const date = (value) => { const time = new Date(value || ""); return Number.isFinite(time.getTime()) ? new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }).format(time) + " MYT" : "Not supplied"; };
  const dayLabel = (value) => new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "short", day: "numeric" }).format(new Date(value + "T04:00:00Z"));
  const link = (text, value, className = "text-link") => {
    const node = el("a", text, className);
    try { const url = new URL(value); if (["https:", "http:"].includes(url.protocol) && !url.username && !url.password && !url.hostname.endsWith(".onion")) { node.href = url.href; node.target = "_blank"; node.rel = "noopener noreferrer"; } } catch { /* An unresolved reference is displayed as text. */ }
    return node;
  };
  const metric = (label, value) => { const node = el("div", "", "threat-metric"); node.append(el("span", label), el("strong", value === null || value === undefined ? "—" : value.toLocaleString())); return node; };
  const words = (value) => value.trim().toLocaleLowerCase().split(/\s+/u).filter(Boolean);
  const periodClaims = () => (data?.claims || []).filter((row) => new Date(row.discovered).getTime() >= Date.now() - Number(find("days").value) * 86400000 && new Date(row.discovered).getTime() <= Date.now());
  const sourceName = (key) => data?.sources.find((source) => source.key === key)?.name || key;
  function filteredClaims() {
    const query = words(find("claim-search").value), group = find("group").value;
    return periodClaims().filter((row) => (!group || row.groupId === group) && query.every((word) => `${row.title} ${row.group} ${row.country || ""} ${row.sector || ""}`.toLocaleLowerCase().includes(word)));
  }
  function briefing() {
    const history = data?.daily || { days: [], briefings: {} }, select = find("day"), previous = select.value;
    select.replaceChildren(new Option(history.days.length ? `Latest · ${dayLabel(history.days[0])}` : "Awaiting daily briefing", ""));
    for (const day of history.days) select.add(new Option(dayLabel(day), day));
    select.value = history.days.includes(previous) ? previous : "";
    const brief = history.briefings[select.value || history.days[0]];
    find("window").textContent = brief ? `Rolling 24 hours: ${date(brief.windowStart)} → ${date(brief.windowEnd)} · Updated ${date(brief.updatedAt)}` : "Briefing history begins when public source data are collected.";
    const metrics = brief?.metrics || {};
    find("daily-metrics").replaceChildren(metric("Published reports · 24h", metrics.reports24h), metric("Public claim posts · 24h", metrics.claimPosts24h), metric("Groups with claim posts · 24h", metrics.claimingGroups24h), metric("CVEs mentioned · 24h", metrics.mentionedCves24h), metric("Mentioned CVEs in KEV · 24h", metrics.kevCves24h), metric("Tracked group names", metrics.catalogueNames));
    const headlines = find("headlines"); headlines.replaceChildren();
    for (const row of brief?.headlines || []) headlines.append(link(`${row.title} · ${row.source}`, row.url, "threat-technique-link"));
    if (!headlines.children.length) headlines.append(el("p", brief?.metrics.reports24h === null || !brief ? "Report coverage unavailable for this briefing." : "No reports in the collected 24-hour window.", "threat-detail-note"));
    const groups = find("top-groups"); groups.replaceChildren();
    for (const row of brief?.topClaimingGroups || []) {
      const group = data.groups.find((item) => item.name.toLocaleLowerCase() === row.name.toLocaleLowerCase());
      groups.append(button(`${row.name} · ${row.count} claim posts`, () => group ? openGroup(group) : findNews(row.name), "threat-related-report"));
    }
    if (!groups.children.length) groups.append(el("p", brief?.metrics.claimPosts24h === null || !brief ? "Claim coverage unavailable for this briefing." : "No public claim posts in the collected 24-hour window.", "threat-detail-note"));
    const notices = brief ? brief.coverage.filter((source) => source.error || source.stale || !source.fetchedAt).length : 0;
    find("daily-note").textContent = `Counts reflect collected source data. Claims are not independently confirmed incidents; an absent post does not establish inactivity. ${history.days.length ? `Daily history: ${dayLabel(history.days.at(-1))} onward (up to ${history.retentionDays} days).` : ""}${notices ? ` ${notices} source snapshots were unavailable or had notices for this briefing.` : ""} ${history.error || ""}`;
  }
  function renderCatalogue() {
    const query = words(find("search").value), coverage = find("catalogue").value;
    const counts = new Map(); for (const row of periodClaims()) counts.set(row.groupId, (counts.get(row.groupId) || 0) + 1);
    const rows = (tab === "groups" ? data?.groups || [] : data?.families || []).filter((row) => query.every((word) => `${row.name} ${(row.aliases || []).join(" ")} ${row.description || ""} ${(row.deepdarkReference?.labels || []).join(" ")}`.toLocaleLowerCase().includes(word)) && (tab === "families" || !coverage || (coverage === "current" ? row.currentCatalogue : coverage === "deepdark" ? row.deepdarkListed : coverage === "archive" ? row.archiveOnly : (counts.get(row.id) || 0) > 0)));
    const pages = Math.max(1, Math.ceil(rows.length / perPage)); page = Math.min(page, pages);
    const known = tab === "groups" ? data?.catalogueKnown : data?.familiesKnown;
    find("result").textContent = known ? `${rows.length} ${tab === "groups" ? "tracked names; aliases may remain separate" : "family reference records; these are not gang counts"}` : "Catalogue sources are loading or unavailable.";
    const grid = find("cards"); grid.replaceChildren();
    for (const row of rows.slice((page - 1) * perPage, page * perPage)) {
      const card = el("article", "", "threat-actor ransom-entry"); card.dataset.ransomEntry = row.id;
      card.append(el("span", tab === "families" ? "MISP · Family reference" : row.currentCatalogue ? "RansomLook · Catalogue name" : row.deepdarkListed ? "deepdarkCTI · Curated reference" : row.archiveOnly ? "Historical archive only" : "Name observed in claim posts", "threat-actor__id"), el("h3", row.name));
      if (tab === "groups" && row.deepdarkListed) card.append(el("p", "Listed by deepdarkCTI", "threat-actor__aliases"));
      if (tab === "families") card.append(el("p", row.description.slice(0, 180) || "Reference description not supplied.", "threat-actor__aliases"));
      else card.append(el("p", data.historyKnown ? `${counts.get(row.id) || 0} collected claim posts · ${find("days").value === "1" ? "24 hours" : find("days").value + " days"}` : "Claim history unavailable", "threat-actor__counts"), el("p", `Latest collected post: ${date(row.lastObserved)}`, "threat-actor__aliases"));
      const open = button(tab === "families" ? "View family reference →" : "View group details →", (event) => tab === "families" ? openFamily(row, event.currentTarget) : openGroup(row, event.currentTarget), "text-link threat-text-button"); open.dataset.ransomOpen = row.id; card.append(open); grid.append(card);
    }
    if (!grid.children.length) grid.append(el("p", known ? "No catalogue records match these filters. Try another name or coverage setting." : "Catalogue data are loading or unavailable. Use Refresh trackers to retry.", "threat-empty"));
    find("prev").disabled = page <= 1; find("next").disabled = page >= pages; find("page").textContent = `Page ${page} of ${pages}`;
    find("catalogue").disabled = tab === "families";
  }
  function renderClaims() {
    const rows = filteredClaims(), pages = Math.max(1, Math.ceil(rows.length / perPage)); claimPage = Math.min(claimPage, pages);
    find("claim-count").textContent = data?.historyKnown ? `${rows.length} collected claim posts match these filters · Discovery dates, not incident dates` : "Public claim history is loading or unavailable.";
    const list = find("claims"); list.replaceChildren();
    for (const row of rows.slice((claimPage - 1) * perPage, claimPage * perPage)) {
      const item = el("article", "", "ransom-claim");
      const heading = button(row.title, (event) => openClaim(row, event.currentTarget), "ransom-claim__title"); heading.dataset.ransomOpen = row.id;
      item.append(heading, el("span", `${row.group} · Discovered ${date(row.discovered)} · Unverified claim`, "ransom-claim__meta")); list.append(item);
    }
    if (!list.children.length) list.append(el("p", data?.historyKnown ? "No collected posts match this window and filters. This does not establish inactivity or absence of incidents." : "The public tracker has not supplied claim history yet.", "threat-empty"));
    find("claim-prev").disabled = claimPage <= 1; find("claim-next").disabled = claimPage >= pages; find("claim-page").textContent = `Page ${claimPage} of ${pages}`;
    const observed = new Set(periodClaims().map((row) => row.groupId));
    find("metrics").replaceChildren(metric("Tracked group names", data?.catalogueKnown ? data.groups.length : null), metric("Ransomware family records", data?.familiesKnown ? data.families.length : null), metric("Claim posts matching filters", data?.historyKnown ? rows.length : null), metric("Groups with collected posts in window", data?.historyKnown ? observed.size : null));
  }
  function renderSources() {
    const container = find("sources"); container.replaceChildren();
    for (const source of data?.sources || []) {
      const item = el("div", "", "threat-source"); item.append(link(source.name, source.url), el("span", `${source.role} · ${source.state} · Collected ${date(source.fetchedAt)}${source.key === "deepdark-gangs" && Number.isFinite(source.count) && Number.isFinite(source.listedRows) ? ` · ${source.count} names / ${source.listedRows} table rows` : ""}${source.upstreamLatest ? ` · Latest source observation/metadata: ${date(source.upstreamLatest)}` : ""}`)); container.append(item);
    }
    find("warnings").textContent = (data?.warnings || []).join(" ") + (data?.coverage.claimsSince ? ` Retained claim history begins ${date(data.coverage.claimsSince)}. History is source-limited and capped at ${data.coverage.claimCap.toLocaleString()} posts.` : "");
  }
  function render() { briefing(); renderCatalogue(); renderClaims(); renderSources(); }
  async function refresh(force = false) {
    if (loading) return; loading = true; clearTimeout(timer); find("refresh").disabled = true;
    try {
      const response = await fetch(`/api/ransomware-intelligence${force ? "?refresh=1" : ""}`, { cache: "no-store", signal: AbortSignal.timeout(20000) });
      const payload = await response.json();
      if (!response.ok || !Array.isArray(payload.groups) || !Array.isArray(payload.families) || !Array.isArray(payload.claims)) throw new Error(payload.message || "Tracker data could not be loaded.");
      data = payload;
      const select = find("group"), chosen = select.value; select.replaceChildren(new Option("All groups", ""));
      for (const group of data.groups) select.add(new Option(group.name, group.id)); select.value = data.groups.some((group) => group.id === chosen) ? chosen : "";
      const degraded = data.sources.filter((source) => source.state !== "ready").length;
      find("status").textContent = `${data.updating ? "Updating public trackers…" : "Tracker collection loaded"} · Checked ${date(data.checkedAt)}${degraded ? ` · ${degraded} sources pending, cached, or unavailable` : ""}`;
      find("status").dataset.state = degraded ? "cached" : "ready"; render();
    } catch (error) {
      find("status").textContent = `${error.message} ${data ? "Showing the last loaded tracker data." : "Use Refresh trackers to retry."}`; find("status").dataset.state = "cached";
    } finally { loading = false; find("refresh").disabled = false; timer = setTimeout(() => { if (!document.hidden) void refresh(); }, !data || data.updating ? 10000 : 300000); }
  }
  function beginModal(name, kind, sourceElement, id) {
    if (!dialog.open) { opener = sourceElement || document.activeElement; openedId = id; dialog.showModal(); document.body.classList.add("ransomware-dialog-open"); }
    title.textContent = name; find("detail-kind").textContent = kind; body.replaceChildren(); body.scrollTop = 0; title.focus();
  }
  function section(heading, note = "") { const node = el("section", "", "threat-detail-section"); node.append(el("h3", heading)); if (note) node.append(el("p", note, "threat-detail-note")); return node; }
  function findNews(name) {
    const search = document.querySelector("[data-threat-search]");
    if (dialog.open) { opener = search; openedId = null; dialog.close(); }
    search.value = name; search.dispatchEvent(new Event("input", { bubbles: true })); document.querySelector("[data-threat-monitor]").scrollIntoView({ block: "start" }); search.focus({ preventScroll: true });
  }
  function showGroupClaims(group) {
    opener = find("group"); openedId = null; dialog.close(); find("group").value = group.id; find("claim-search").value = ""; claimPage = 1; renderClaims(); document.getElementById("ransomware-claims-title").scrollIntoView({ block: "start" });
  }
  function openGroup(group, sourceElement, backClaim = null) {
    beginModal(group.name, "Catalogue name · activity requires source review", sourceElement, group.id);
    if (backClaim) body.append(button("← Back to claim post", () => openClaim(backClaim)));
    const overview = section("Catalogue coverage", "Variants and aliases can remain separate entries. An available tracker source or catalogue listing does not prove a gang is currently operational.");
    overview.append(el("p", group.sources.map(sourceName).join(" · ")), el("p", `Latest collected claim post: ${date(group.lastObserved)}`), link("Open tracker/reference ↗", group.url)); body.append(overview);
    if (group.deepdarkReference) {
      const listing = group.deepdarkReference;
      const reference = section("deepdarkCTI catalogue evidence", "The publisher's site-status labels are reference metadata. They do not establish gang activity, a confirmed incident, or independent availability checks.");
      reference.append(el("p", `Publisher labels: ${listing.statuses.join(", ")} · ${listing.rows} source table rows`), el("p", `Listing names: ${listing.labels.join(" · ")}`), link("Read deepdarkCTI ransomware source ↗", listing.reference)); body.append(reference);
    }
    const observations = section("Collected claim posts", "Operator claims are not independently verified incidents. Timestamps are tracker discovery times, not attack dates.");
    const rows = periodClaims().filter((row) => row.groupId === group.id); observations.append(el("p", `${rows.length} retained posts in the selected ${find("days").value === "1" ? "24-hour" : find("days").value + "-day"} window.`));
    for (const row of rows.slice(0, 12)) observations.append(button(`${row.title} · ${date(row.discovered)}`, () => openClaim(row), "threat-related-report"));
    if (!rows.length) observations.append(el("p", "No posts were collected for this group in this window. This does not establish inactivity."));
    observations.append(button("Filter claim list to this group →", () => showGroupClaims(group))); body.append(observations);
    const news = section("News name matches & exploitation context", "These are matches in collected publisher text, not proof that this group used every mentioned CVE or technology. Documented TTPs remain separate in ATT&CK group profiles and source research.");
    const matches = (data.newsReports || []).filter((row) => row.ransomwareIds.includes(group.id));
    for (const row of matches.slice(0, 10)) news.append(link(`${row.title} · ${row.source} · ${date(row.published)}`, row.url, "threat-technique-link"));
    if (!matches.length) news.append(el("p", "No name matches in the currently collected reporting. TTP and exploit details are not inferred from claim titles."));
    news.append(button("Search activity reporting for this name →", () => findNews(group.name))); body.append(news);
  }
  function openFamily(family, sourceElement) {
    beginModal(family.name, "MISP ransomware galaxy · family reference", sourceElement, family.id);
    const info = section("Ransomware family reference", "A family or variant record is not a distinct gang, confirmed active operation, or attribution of a claim post.");
    info.append(el("p", family.description || "Description not supplied."), el("p", `Aliases: ${family.aliases.join(", ") || "Not supplied"}`), link("MISP ransomware galaxy ↗", "https://github.com/MISP/misp-galaxy/blob/main/clusters/ransomware.json")); body.append(info);
    const refs = section("Published references"); for (const url of family.references) refs.append(link(url, url, "threat-technique-link"));
    if (!family.references.length) refs.append(el("p", "No external reference supplied by the catalogue.")); body.append(refs);
    body.append(button("Search activity reporting for this name →", () => findNews(family.name)));
  }
  function openClaim(row, sourceElement) {
    beginModal(row.title, "Public operator claim · not independently verified", sourceElement, row.id);
    const info = section("Tracker observation", "The source records an operator's claim. The victim name, claim content, attribution, and breach are not independently verified by SEC//OPS.");
    info.append(el("p", `Claiming name: ${row.group}`), el("p", `Tracker discovery time: ${date(row.discovered)}`), el("p", `Country supplied by tracker: ${row.country || "Not supplied"} · Sector: ${row.sector || "Not supplied"}`), el("p", `Sources: ${row.sourceKeys.map(sourceName).join(" · ")}`), link("Open public tracker ↗", row.url));
    const group = data.groups.find((item) => item.id === row.groupId); if (group) info.append(button("View claiming group →", () => openGroup(group, null, row))); body.append(info);
  }
  find("refresh").addEventListener("click", () => { void refresh(true); }); find("day").addEventListener("change", briefing);
  document.querySelectorAll("[data-ransom-tab]").forEach((node) => node.addEventListener("click", () => { tab = node.dataset.ransomTab; page = 1; find("catalogue").value = ""; for (const peer of document.querySelectorAll("[data-ransom-tab]")) peer.setAttribute("aria-pressed", String(peer === node)); renderCatalogue(); }));
  for (const name of ["search", "catalogue"]) find(name).addEventListener(name === "search" ? "input" : "change", () => { page = 1; renderCatalogue(); });
  for (const name of ["claim-search", "group", "days"]) find(name).addEventListener(name === "claim-search" ? "input" : "change", () => { claimPage = 1; renderClaims(); if (name === "days") renderCatalogue(); });
  find("reset").addEventListener("click", () => { for (const name of ["search", "catalogue", "claim-search", "group"]) find(name).value = ""; find("days").value = "30"; page = claimPage = 1; renderCatalogue(); renderClaims(); });
  find("prev").addEventListener("click", () => { page -= 1; renderCatalogue(); }); find("next").addEventListener("click", () => { page += 1; renderCatalogue(); });
  find("claim-prev").addEventListener("click", () => { claimPage -= 1; renderClaims(); }); find("claim-next").addEventListener("click", () => { claimPage += 1; renderClaims(); });
  find("close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => { const rect = dialog.getBoundingClientRect(); if (event.target === dialog && (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom)) dialog.close(); });
  dialog.addEventListener("close", () => { document.body.classList.remove("ransomware-dialog-open"); const replacement = openedId && document.querySelector(`[data-ransom-open="${openedId}"]`); (opener?.isConnected ? opener : replacement || find("search")).focus({ preventScroll: true }); opener = null; openedId = null; });
  let calendarDay = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
  window.setInterval(() => { const day = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date()); if (day !== calendarDay && !document.hidden) { calendarDay = day; void refresh(); } }, 60000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) void refresh(); }); window.addEventListener("pagehide", () => clearTimeout(timer));
  render(); void refresh();
})();
