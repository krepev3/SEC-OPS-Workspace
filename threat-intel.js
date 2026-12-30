"use strict";
(() => {
  const root = document.querySelector("[data-threat-monitor]");
  if (!root) return;
  const find = (name) => document.querySelector(`[data-threat-${name}]`);
  const dialog = find("dialog"), body = find("detail-body"), title = find("detail-title");
  const fields = { search: find("search"), days: find("days"), actor: find("actor-filter"), region: find("region"), product: find("product"), source: find("source") };
  let data = null, page = 1, actorLimit = 8, timer = null, loading = false, modalVersion = 0, opener = null;
  let modalKey = null;
  const pageSize = 6, profiles = new Map();
  const element = (tag, value = "", className = "") => {
    const node = document.createElement(tag); node.textContent = value; node.className = className; return node;
  };
  const button = (label, action, className = "portal-button") => {
    const node = element("button", label, className); node.type = "button"; node.addEventListener("click", action); return node;
  };
  const safeUrl = (value) => {
    try { const url = new URL(value); return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password ? url.href : null; } catch { return null; }
  };
  const link = (label, url, className = "text-link") => {
    const node = element("a", label, className), destination = safeUrl(url);
    if (destination) { node.href = destination; if (new URL(destination).origin !== location.origin) { node.target = "_blank"; node.rel = "noopener noreferrer"; } }
    return node;
  };
  const date = (value) => {
    const parsed = new Date(value || "");
    return Number.isFinite(parsed.getTime()) ? new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }).format(parsed) + " MYT" : "Not supplied";
  };
  const tags = (values, empty = "Not specified in feed text") => {
    const node = element("div", "", "threat-tags");
    for (const value of values || []) node.append(element("span", value));
    if (!node.children.length) node.append(element("span", empty, "threat-tags__empty"));
    return node;
  };
  const names = (row) => [...new Map([...(row.actorIds || []).map((id) => data?.actors.find((actor) => actor.id === id)?.name || id), ...(row.ransomwareNames || [])].map((name) => [name.toLocaleLowerCase(), name])).values()];
  const inPeriod = (row) => {
    const stamp = new Date(row.published).getTime();
    return stamp >= Date.now() - Number(fields.days.value) * 86400000 && stamp <= Date.now() + 300000;
  };
  const knownKevs = (row, context = data) => (row.cves || []).filter((id) => context?.kevEntries?.[id]);
  const section = (heading, explanation = "") => {
    const node = element("section", "", "threat-detail-section"); node.append(element("h3", heading));
    if (explanation) node.append(element("p", explanation, "threat-detail-note")); return node;
  };
  function options(select, values, first) {
    const chosen = select.value;
    select.replaceChildren(new Option(first, ""));
    for (const [value, label] of values) select.add(new Option(label, value));
    select.value = [...select.options].some((option) => option.value === chosen) ? chosen : "";
  }
  function filteredStories() {
    const query = fields.search.value.trim().toLocaleLowerCase().split(/\s+/u).filter(Boolean);
    return (data?.stories || []).filter((row) => inPeriod(row) && (!fields.actor.value || (fields.actor.value.startsWith("ransom:") ? (row.ransomwareIds || []).includes(fields.actor.value.slice(7)) : row.actorIds.includes(fields.actor.value))) &&
      (!fields.region.value || (fields.region.value === "unknown" ? !row.regions.length : row.regions.includes(fields.region.value))) &&
      (!fields.product.value || row.products.includes(fields.product.value)) && (!fields.source.value || row.sourceKey === fields.source.value) &&
      query.every((word) => [row.title, row.source, ...names(row), ...(row.otherNames || []), ...(row.cves || []), ...(row.products || []), ...(row.regions || []), ...(row.behaviors || [])].join(" ").toLocaleLowerCase().includes(word)));
  }
  function metric(label, count, important = false) {
    const node = element("div", "", "threat-metric");
    if (important) node.dataset.importance = "high";
    node.append(element("span", label), element("strong", count === null ? "—" : count.toLocaleString())); return node;
  }
  function renderStories() {
    const rows = filteredStories(), pages = Math.max(1, Math.ceil(rows.length / pageSize));
    page = Math.min(page, pages);
    const confirmed = Boolean(data?.reporting.fetchedAt), metrics = find("metrics");
    metrics.replaceChildren(metric("Reports matching filters", confirmed ? rows.length : null), metric("Reports with group name matches", confirmed ? rows.filter((row) => row.actorIds.length || row.ransomwareIds?.length).length : null),
      metric("Reports mentioning CVEs", confirmed ? rows.filter((row) => row.cves.length).length : null), metric("Reports mentioning KEV CVEs", confirmed && data.kev.state !== "unavailable" ? rows.filter((row) => knownKevs(row).length).length : null, data?.kev.state === "available" && rows.some((row) => knownKevs(row).length)));
    find("result-count").textContent = confirmed ? `${rows.length} reports · Publication window: ${fields.days.value} days · Name matches require source review` : "Waiting for public reporting sources…";
    const grid = find("stories"); grid.replaceChildren();
    for (const row of rows.slice((page - 1) * pageSize, page * pageSize)) {
      const card = element("article", "", "threat-story");
      if (knownKevs(row).length && data.kev.state === "available") card.dataset.importance = "high";
      const meta = element("div", "", "threat-story__meta"); meta.append(element("span", row.source), element("time", date(row.published)));
      const heading = element("h3"), open = button(row.title, (event) => openReport(row, event.currentTarget), "threat-story__title");
      open.dataset.threatOpenStory = row.id; heading.append(open);
      card.append(meta, heading, element("p", `${names(row).join(", ") || (row.otherNames || []).join(", ") || "Group not mapped in feed text"}`, "threat-story__names"));
      card.append(tags([...(row.products || []).slice(0, 2), ...(row.cves || []).slice(0, 2)]));
      const flags = element("div", "", "threat-story__flags");
      if (knownKevs(row).length) flags.append(element("span", data.kev.state === "available" ? "KEV CVE mentioned" : "KEV match · cached catalogue", data.kev.state === "available" ? "threat-flag" : "threat-flag threat-flag--reported"));
      if (row.exploitationLanguage) flags.append(element("span", "Exploitation language in report", "threat-flag threat-flag--reported"));
      card.append(flags);
      const footer = element("div", "", "threat-story__footer"); footer.append(button("Report details →", (event) => openReport(row, event.currentTarget), "text-link threat-text-button"), link("Read source ↗", row.url)); card.append(footer); grid.append(card);
    }
    if (!grid.children.length) grid.append(element("p", confirmed ? "No reports match these filters. Try a wider publication window or reset the filters." : data?.reporting.state === "unavailable" ? "Reports are unavailable. Refresh to retry; saved reporting will remain available when present." : "Collecting reports from public feeds…", "threat-empty"));
    find("previous").disabled = page <= 1; find("next").disabled = page >= pages;
    find("page").textContent = `Page ${page} of ${pages}`;
  }
  function renderActors() {
    const query = find("actor-search").value.trim().toLocaleLowerCase().split(/\s+/u).filter(Boolean);
    const rows = (data?.actors || []).filter((actor) => query.every((word) => [actor.name, actor.id, ...actor.aliases].join(" ").toLocaleLowerCase().includes(word)));
    find("actor-count").textContent = data?.registry.fetchedAt ? `${rows.length} matching groups · ATT&CK Enterprise ${data.registry.version || "collection"} · Collected ${date(data.registry.fetchedAt)}${data.registry.state === "cached" ? " · Cached" : ""}` : "Loading the ATT&CK group catalogue…";
    const grid = find("actors"); grid.replaceChildren();
    for (const actor of rows.slice(0, actorLimit)) {
      const card = element("article", "", "threat-actor");
      card.append(element("span", actor.id, "threat-actor__id"), element("h3", actor.name), element("p", actor.aliases.filter((alias) => alias.toLocaleLowerCase() !== actor.name.toLocaleLowerCase()).slice(0, 3).join(" · ") || "Aliases not supplied", "threat-actor__aliases"));
      const reports = (data?.stories || []).filter((row) => inPeriod(row) && row.actorIds.includes(actor.id)).length;
      card.append(element("p", `${actor.techniqueCount} historical TTPs · ${actor.softwareCount} tools / malware · ${reports} report name matches`, "threat-actor__counts"));
      const open = button("View group profile →", (event) => openActor(actor.id, event.currentTarget), "text-link threat-text-button"); open.dataset.threatOpenActor = actor.id; card.append(open); grid.append(card);
    }
    if (!grid.children.length) grid.append(element("p", data?.registry.fetchedAt ? "No documented group matches this name or alias. New or untracked groups may appear only in reporting." : "The group catalogue is loading or unavailable; report monitoring can continue independently.", "threat-empty"));
    find("more-actors").hidden = rows.length <= actorLimit;
  }
  function renderSources() {
    const container = find("sources"); container.replaceChildren();
    for (const source of data?.sources || []) {
      const item = element("div", "", "threat-source");
      item.append(link(source.name, source.url), element("span", `${source.kind} · ${source.state} · Last successful collection: ${date(source.fetchedAt)}`)); container.append(item);
    }
    find("warnings").textContent = (data?.warnings || []).join(" ");
  }
  async function refresh(force = false) {
    if (loading) return;
    loading = true; clearTimeout(timer); find("refresh").disabled = true;
    try {
      const response = await fetch(`/api/threat-intelligence${force ? "?refresh=1" : ""}`, { cache: "no-store", signal: AbortSignal.timeout(20000) });
      const incoming = await response.json();
      if (!response.ok || !Array.isArray(incoming.actors) || !Array.isArray(incoming.stories)) throw new Error(incoming.message || "Invalid threat intelligence response.");
      if (data?.registry.fetchedAt !== incoming.registry.fetchedAt) profiles.clear();
      data = incoming;
      options(fields.actor, [...data.actors.map((actor) => [actor.id, `${actor.name} · ${actor.id}`]), ...(data.ransomwareIndex || []).map((group) => [`ransom:${group.id}`, `${group.name} · Ransomware catalogue`])], "All reports");
      options(fields.product, [...new Set(data.stories.flatMap((row) => row.products))].sort().map((value) => [value, value]), "All technologies");
      options(fields.source, data.sources.map((source) => [source.key, source.name]), "All publishers");
      const pendingFeeds = data.sources.filter((source) => source.state !== "ready").length;
      find("status").textContent = `${data.updating || data.matching ? "Updating public sources and group name matches…" : "Public intelligence loaded"} · Reports: ${data.reporting.state} · ATT&CK: ${data.registry.state}${pendingFeeds ? ` · ${pendingFeeds} feeds pending, cached, or unavailable` : ""} · Checked ${date(data.checkedAt)}`;
      find("status").dataset.state = data.reporting.state === "cached" || data.registry.state === "cached" || pendingFeeds ? "cached" : "ready";
      renderStories(); renderActors(); renderSources();
    } catch (failure) {
      find("status").textContent = `${failure.name === "TimeoutError" ? "Threat intelligence request timed out." : failure.message} ${data ? "Showing the last loaded information." : "Refresh to retry."}`;
      find("status").dataset.state = "cached";
    } finally {
      loading = false; find("refresh").disabled = false;
      timer = setTimeout(() => { if (!document.hidden) void refresh(); }, !data || data.updating || data.matching ? 10000 : 60000);
    }
  }
  function beginModal(label, kind, sourceElement, key) {
    modalVersion += 1;
    if (!dialog.open) { opener = sourceElement || document.activeElement; modalKey = key; dialog.showModal(); document.body.classList.add("threat-intel-dialog-open"); }
    title.textContent = label; find("detail-kind").textContent = kind; body.replaceChildren(); body.scrollTop = 0; title.focus(); return modalVersion;
  }
  function cveLinks(values, context) {
    const container = element("div", "", "threat-cves");
    for (const id of values || []) {
      if (!/^CVE-\d{4}-\d{4,19}$/.test(id)) continue;
      const row = element("div", "", "threat-cve"); row.append(link(id, `https://nvd.nist.gov/vuln/detail/${id}`), link("Look up CVE →", `${location.origin}/vulnerability-intelligence.html?cve=${encodeURIComponent(id)}#cve-lookup`));
      const kev = context?.kevEntries?.[id];
      row.append(element("span", kev ? `${context.kev.state === "available" ? "CISA KEV" : "Cached KEV match"} · Added ${kev.dateAdded} · ${kev.vendor || ""} ${kev.product || ""}` : context?.kev.fetchedAt ? "Not present in the loaded KEV catalogue" : "KEV catalogue unavailable", "threat-cve__status"));
      if (kev && context.kev.url) row.append(link("CISA KEV source ↗", context.kev.url));
      container.append(row);
    }
    if (!container.children.length) container.append(element("p", "No CVE identifier supplied in this source material. Review the original source for attacks involving credential abuse, phishing, or other methods."));
    return container;
  }
  function openReport(row, sourceElement, backActor = null) {
    beginModal(row.title, `${row.kind} · Feed-text evidence`, sourceElement, { kind: "story", id: row.id });
    if (backActor) body.append(button("← Back to group profile", () => openActor(backActor)));
    const meta = section("Report source", "Publication date is not necessarily the incident date.");
    meta.append(element("p", `${row.source} · Published ${date(row.published)}`), link("Read original reporting ↗", row.url)); body.append(meta);
    const actors = section("Group names mentioned", "Automatic name matches against ATT&CK aliases are leads for review, not independently verified attribution.");
    for (const id of row.actorIds || []) actors.append(button(data.actors.find((actor) => actor.id === id)?.name || id, () => openActor(id, null, row), "portal-button threat-group-button"));
    actors.append(tags(row.otherNames || [], row.actorIds.length ? "Review the source for the relationship between these names." : "No group name mapped to the ATT&CK catalogue.")); body.append(actors);
    const exploits = section("CVEs & technologies mentioned", "These are references in the feed text. They do not establish that a named actor exploited every CVE or attacked every product. Open a CVE to review affected versions and builds.");
    if (row.exploitationLanguage) exploits.append(element("p", "The feed contains active-exploitation language. Review the original report for the exact vulnerability, actor, and evidence.", "threat-detail-note"));
    exploits.append(cveLinks(row.cves, data), tags(row.products));
    exploits.append(element("p", `KEV catalogue collected ${date(data.kev.fetchedAt)}. KEV means exploitation has been recorded somewhere; it does not establish use by this actor or in this report.`, "threat-detail-note")); body.append(exploits);
    const behaviors = section("Reported behavior keywords", "Keywords were detected in publisher feed text. They are not confirmed ATT&CK technique mappings."); behaviors.append(tags(row.behaviors)); body.append(behaviors);
    const techniques = section("Explicit ATT&CK IDs in reporting", "Only technique IDs explicitly present in feed text are listed here; a mention may be background or defensive context.");
    for (const id of row.techniques || []) { const known = data.techniqueIndex?.[id]; techniques.append(known ? link(`${id} · ${known.name} ↗`, known.url, "threat-technique-link") : element("p", `${id} · Not resolved in the loaded ATT&CK collection`)); }
    if (!row.techniques.length) techniques.append(element("p", "The feed text did not supply explicit ATT&CK technique IDs.")); body.append(techniques);
    const geo = section("Regions mentioned", "A geographic mention may describe a victim, actor background, infrastructure, or context. It does not establish attack origin or victim location."); geo.append(tags(row.regions)); body.append(geo);
  }
  async function openActor(id, sourceElement, backReport = null) {
    if (!/^G\d{4}$/.test(id)) return;
    const cached = profiles.get(id), version = beginModal(data?.actors.find((actor) => actor.id === id)?.name || id, "Historical ATT&CK reference", sourceElement, { kind: "actor", id });
    body.append(element("p", "Loading the documented group profile…"));
    try {
      let detail = cached?.expires > Date.now() ? cached.data : null;
      if (!detail) {
        const response = await fetch(`/api/threat-intelligence?actor=${encodeURIComponent(id)}`, { cache: "no-store", signal: AbortSignal.timeout(20000) });
        detail = await response.json();
        if (!response.ok || !detail.actor) throw new Error(detail.message || "Group details are loading or unavailable. Try again shortly.");
        profiles.set(id, { data: detail, expires: Date.now() + 300000 });
      }
      if (version !== modalVersion || !dialog.open) return;
      renderProfile(detail, backReport);
    } catch (failure) {
      if (version !== modalVersion || !dialog.open) return;
      body.replaceChildren(element("p", failure.message), button("Retry group profile", () => openActor(id)));
    }
  }
  function renderProfile(context, backReport) {
    const actor = context.actor; body.replaceChildren();
    if (backReport) body.append(button("← Back to report", () => openReport(backReport)));
    const background = section(`${actor.id} · ${actor.name}`, `ATT&CK Enterprise ${context.registry.version || "collection"} · Group record updated ${date(actor.modified)} · Source collected ${date(context.registry.fetchedAt)} · ${context.registry.state}`);
    background.append(link("Read MITRE group profile ↗", actor.url), element("p", actor.description), tags(actor.aliases)); body.append(background);
    const platforms = section("Referenced technique platforms", "Platforms associated with the group's historical ATT&CK techniques. This is not a current victim inventory or a list of affected OS builds."); platforms.append(tags(actor.platforms, "Platforms not supplied")); body.append(platforms);
    const ttp = section("Documented tactics, techniques & procedures", "Historical group-to-technique relationships from ATT&CK. Procedure notes and references show the basis of each relationship; they do not establish use in every recent report.");
    const search = element("input"); search.type = "search"; search.placeholder = "Search a technique ID, tactic, platform, or procedure…"; search.className = "threat-ttp-search"; search.setAttribute("aria-label", "Search historical TTPs");
    const count = element("p", "", "threat-detail-note"), list = element("div", "", "threat-ttp-list"); let limit = 12;
    const more = button("Show more TTPs", () => { limit += 12; renderTtps(); });
    function renderTtps() {
      const query = search.value.trim().toLocaleLowerCase();
      const rows = actor.techniques.filter((row) => !query || `${row.id} ${row.name} ${row.tactics.join(" ")} ${row.platforms.join(" ")} ${row.procedure}`.toLocaleLowerCase().includes(query));
      count.textContent = `${rows.length} historical techniques`; list.replaceChildren();
      for (const row of rows.slice(0, limit)) {
        const entry = element("details", "", "threat-ttp"); entry.append(element("summary", `${row.id} · ${row.name}`));
        entry.append(element("p", `Tactics: ${row.tactics.join(", ") || "Not supplied"}`), element("p", `Platforms: ${row.platforms.join(", ") || "Not supplied"}`), element("p", row.procedure || "Procedure text not supplied; review the ATT&CK technique and original references."));
        entry.append(link("ATT&CK technique ↗", row.url));
        for (const ref of (row.references || []).slice(0, 5)) entry.append(link(ref.title + " ↗", ref.url, "threat-technique-link")); list.append(entry);
      }
      more.hidden = rows.length <= limit;
    }
    search.addEventListener("input", () => { limit = 12; renderTtps(); }); ttp.append(search, count, list, more); renderTtps(); body.append(ttp);
    const software = section("Tools & malware documented by ATT&CK");
    for (const row of actor.software) software.append(link(`${row.name} · ${row.id} · ${row.type} ↗`, row.url, "threat-technique-link"));
    if (!actor.software.length) software.append(element("p", "No direct software relationship supplied by this collection.")); body.append(software);
    const cves = section("CVEs mentioned in historical procedure notes", "Review the linked TTP procedure and its sources for the precise actor-to-vulnerability relationship. A current news mention alone is not evidence of exploitation."); cves.append(cveLinks(actor.cves, context)); body.append(cves);
    const reports = section("Related reporting: group name matches", `Publication window: ${fields.days.value} days. Matching a group name or alias does not independently confirm attribution.`);
    const matching = context.stories.filter(inPeriod);
    for (const row of matching.slice(0, 15)) reports.append(button(`${row.title} · ${row.source} · ${date(row.published)}`, () => openReport(row, null, actor.id), "threat-related-report"));
    if (!matching.length) reports.append(element("p", "No matching reports in the collected feed history for this window. This does not mean the group is inactive.")); body.append(reports);
    const refs = section("Group source references"); for (const ref of actor.references) refs.append(link(ref.title + " ↗", ref.url, "threat-technique-link")); body.append(refs);
  }
  find("refresh").addEventListener("click", () => { void refresh(true); });
  for (const [key, field] of Object.entries(fields)) field.addEventListener(key === "search" ? "input" : "change", () => { page = 1; renderStories(); if (key === "days") renderActors(); });
  find("reset").addEventListener("click", () => { fields.search.value = ""; fields.days.value = "30"; for (const key of ["actor", "region", "product", "source"]) fields[key].value = ""; page = 1; renderStories(); renderActors(); });
  find("previous").addEventListener("click", () => { page -= 1; renderStories(); }); find("next").addEventListener("click", () => { page += 1; renderStories(); });
  find("actor-search").addEventListener("input", () => { actorLimit = 8; renderActors(); }); find("more-actors").addEventListener("click", () => { actorLimit += 8; renderActors(); });
  find("close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => { const rect = dialog.getBoundingClientRect(); if (event.target === dialog && (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom)) dialog.close(); });
  dialog.addEventListener("close", () => {
    modalVersion += 1; document.body.classList.remove("threat-intel-dialog-open");
    const replacement = modalKey && document.querySelector(modalKey.kind === "actor" ? `[data-threat-open-actor="${modalKey.id}"]` : `[data-threat-open-story="${modalKey.id}"]`);
    (opener?.isConnected ? opener : replacement || fields.search).focus({ preventScroll: true }); opener = null; modalKey = null;
  });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) void refresh(); });
  window.addEventListener("pagehide", () => { clearTimeout(timer); modalVersion += 1; });
  renderStories(); renderActors(); void refresh();
})();
