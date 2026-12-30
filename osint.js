"use strict";
(() => {
  const find = (name) => document.querySelector(`[data-osint-${name}]`);
  if (!find("form")) return;
  const el = (tag, text = "", className = "") => { const node = document.createElement(tag); node.textContent = text; node.className = className; return node; };
  const button = (text, action, className = "portal-button") => { const node = el("button", text, className); node.type = "button"; node.addEventListener("click", action); return node; };
  const empty = (heading, detail) => { const node = el("div", "", "osint-empty"); node.append(el("h3", heading), el("p", detail)); return node; };
  const date = (value) => { const stamp = new Date(value || ""); return Number.isFinite(stamp.getTime()) ? new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }).format(stamp) + " MYT" : "Not recorded"; };
  const safeUrl = (value) => {
    if (typeof value !== "string" || value.length > 2048 || !/^https?:\/\//iu.test(value) || /[\s\\<>\x00-\x1f\x7f]/u.test(value)) return null;
    try { const url = new URL(value); return ["https:", "http:"].includes(url.protocol) && url.hostname && !url.username && !url.password ? url.href : null; } catch { return null; }
  };
  const link = (text, value, className = "text-link") => { const node = el("a", text, className), href = safeUrl(value); if (href) { node.href = href; node.target = "_blank"; node.rel = "noopener noreferrer"; node.referrerPolicy = "no-referrer"; } return node; };
  const hints = {
    person: ["Person name", "e.g. Grace Hopper", "Names can match several people. Review each candidate against independent public sources."],
    username: ["Username", "e.g. octocat", "Enter a public username, optionally beginning with @. A reused username does not establish a shared identity."],
    organisation: ["Organisation name", "e.g. Mozilla", "Find public reference and account candidates, then verify the organisation through its original sources."],
    domain: ["Public domain", "e.g. example.com", "Use a domain without https:// or a path. Sources query public DNS and existing indexes; they do not scan the website."],
    ip: ["Public IP address", "e.g. 8.8.8.8", "Use a public IPv4 or IPv6 address. Routing context describes networks, not people or device locations."]
  };
  const reviews = { lead: "Unverified lead", corroborated: "Corroborated by analyst", dismissed: "Dismissed by analyst" };
  const storageKey = "secops.osint.notebook.v1";
  let catalog = null, result = null, resultPage = 1, generation = 0, controller = null, notes = [], editing = null, opener = null, storageOK = true, lookupType = find("type").value;
  function showError(text) { find("error").textContent = text; find("error").hidden = !text; find("query").setAttribute("aria-invalid", String(Boolean(text))); }
  function selected() { return [...find("sources").querySelectorAll("input:checked")].map((node) => node.value); }
  function selectionLabel() { const ids = selected(); find("selected").textContent = ids.length ? `${ids.length} selected: ${catalog.sources.filter((source) => ids.includes(source.id)).map((source) => source.name).join(", ")}` : "No sources selected. Choose at least one application."; }
  function sourceOptions(useDefaults = true) {
    if (!catalog) return;
    const kind = find("type").value, defaults = catalog.defaults[kind];
    find("sources").replaceChildren();
    for (const source of catalog.sources.filter((item) => item.types.includes(kind))) {
      const label = el("label", "", "osint-source-option"), checkbox = document.createElement("input"), text = el("span");
      checkbox.type = "checkbox"; checkbox.value = source.id; checkbox.disabled = source.configured === false; checkbox.checked = !checkbox.disabled && useDefaults && defaults.includes(source.id); checkbox.addEventListener("change", selectionLabel);
      text.append(el("strong", source.name), el("span", source.configured === false ? "Not configured" : source.mode === "collect" ? "Collect public results" : "Open search", "osint-source-mode"), el("small", source.description));
      if (source.configured === false) text.append(el("small", "Configure the API key in Administrator maintenance, then reload this page."));
      label.append(checkbox, text); find("sources").append(label);
    }
    selectionLabel();
  }
  function clearLookup() {
    generation++; controller?.abort(); result = null; showError(""); find("query").value = "";
    find("submit").disabled = !catalog; find("form").removeAttribute("aria-busy"); find("submit").textContent = "Run public lookup";
    find("results").replaceChildren(empty("Ready for a new lookup", "Select your sources, then enter a public identifier.")); find("search-links").replaceChildren(); find("source-status").replaceChildren(); find("results-note").textContent = ""; find("result-count").textContent = "No lookup yet";
    find("status").textContent = "Lookup cleared. Saved notebook observations are unchanged.";
    find("pagination").hidden = true;
  }
  function cveLinks(rows) {
    const list = el("div", "", "osint-cve-links");
    for (const row of rows.slice(0, 25)) {
      if (!/^CVE-\d{4}-\d{4,19}$/u.test(row.id)) continue;
      const item = el("a", row.id, "text-link"); item.href = `/vulnerability-intelligence.html?cve=${encodeURIComponent(row.id)}`;
      item.title = row.verified === true ? "Marked verified by Shodan; confirm installed product and version" : "Reported by Shodan; applicability not verified here";
      list.append(item);
    }
    if (rows.length > 25) list.append(el("span", `${rows.length - 25} more associations in Shodan`));
    return list;
  }
  function shodanDetails(host) {
    const root = el("div", "", "osint-host"), metadata = el("dl");
    for (const [label, value] of [["Organisation", host.organisation || "Not supplied"], ["ASN", host.asn || "Not supplied"], ["Reported OS", host.os || "Not supplied"], ["Hostnames", host.hostnames.join(", ") || "Not supplied"], ["Latest index observation", date(host.observedAt)]]) metadata.append(el("dt", label), el("dd", value));
    root.append(metadata);
    if (host.cves.length) { const block = el("div", "", "osint-host-cves"); block.append(el("strong", "Reported CVE associations"), cveLinks(host.cves)); root.append(block); }
    const details = el("details", "", "osint-services"); details.append(el("summary", `Indexed services (${host.services.length})`));
    for (const row of host.services) {
      const entry = el("div", "", "osint-service"); entry.append(el("strong", `${row.port}/${row.transport || "unknown"} · ${[row.product, row.version].filter(Boolean).join(" ") || "Product not supplied"}`), el("span", `Observed ${date(row.observedAt)}`, "osint-label"));
      if (row.cves.length) { entry.append(el("span", "Shodan CVE associations", "osint-label"), cveLinks(row.cves)); }
      details.append(entry);
    }
    if (!host.services.length) details.append(el("p", "No service details supplied by Shodan."));
    root.append(details, el("p", "These are indexed observations, not a live scan. Reported OS and CVE associations may be incomplete or outdated; confirm the installed product, version and configuration.", "osint-help"));
    return root;
  }
  function renderResult() {
    const groups = new Map();
    for (const row of result.results) { if (!groups.has(row.sourceId)) groups.set(row.sourceId, []); groups.get(row.sourceId).push(row); }
    const rows = [], searches = result.searches;
    for (let index = 0; index < Math.max(0, ...[...groups.values()].map((items) => items.length)); index++) for (const items of groups.values()) if (items[index]) rows.push(items[index]);
    find("result-count").textContent = `${rows.length} source observations · ${searches.length} prepared searches`;
    find("status").textContent = `${catalog.types.find((item) => item.id === result.type).name}: ${result.query} · Checked ${date(result.checkedAt)}${result.partial ? " · Some sources could not be checked" : ""}`;
    const statuses = find("source-status"); statuses.replaceChildren();
    const labels = { ready: "collected", empty: "no results returned", unavailable: "unavailable", "rate-limited": "access limited", "access-limited": "access denied", unconfigured: "not configured", unsupported: "format unsupported" };
    for (const source of result.sources) { const tag = el("span", `${source.name} · ${labels[source.state] || source.state}${source.cached ? " · Cached up to 5 minutes" : ""}${source.message && (!["ready", "empty"].includes(source.state) || source.id === "shodan-api") ? ` · ${source.message}` : ""}`); tag.dataset.state = source.state; statuses.append(tag); }
    const grid = find("results"); grid.replaceChildren();
    const pages = Math.max(1, Math.ceil(rows.length / 6)); resultPage = Math.max(1, Math.min(pages, resultPage));
    find("pagination").hidden = pages <= 1; find("previous").disabled = resultPage <= 1; find("next").disabled = resultPage >= pages; find("result-page").textContent = `Page ${resultPage} of ${pages}`;
    for (const row of rows.slice((resultPage - 1) * 6, resultPage * 6)) {
      const card = el("article", "", "osint-card"); card.dataset.osintResult = row.id;
      const context = ["wikipedia", "wikidata"].includes(row.sourceId) ? "Public reference lead" : row.sourceId === "github" ? "Account candidate · identity not verified" : "Public infrastructure observation";
      card.append(el("span", row.source, "osint-label"), el("h3", row.title), el("p", row.description), el("span", `${context} · ${date(row.collectedAt)}`, "osint-label"));
      if (row.sourceId === "shodan-api" && row.host) card.append(shodanDetails(row.host));
      const actions = el("div", "", "osint-actions"); actions.append(link("Open source", row.url), button("Save source", () => openNote({ title: row.title, url: row.url, source: row.source, review: "lead", notes: `Lookup: ${result.query}\n${row.description}`, observedAt: row.collectedAt })));
      card.append(actions); grid.append(card);
    }
    if (!rows.length) grid.append(empty(result.sources.length ? result.partial ? "Collection incomplete" : "No source candidates returned" : "Your searches are prepared", result.sources.length ? "Review source status and try the prepared searches. No result here does not establish that a person, account or indicator does not exist." : "Select a search below to open it on that platform. Search links have not been scraped or checked for results."));
    const links = find("search-links"); links.replaceChildren();
    if (searches.length) {
      links.append(el("h3", "Search on selected platforms")); const list = el("div", "", "osint-link-grid");
      for (const item of searches) { const node = link("", item.url, "osint-search-link"); node.append(el("strong", item.name), el("span", item.description)); list.append(node); } links.append(list);
    }
    find("results-note").textContent = `Reference searches can also return related topics. ${result.notice}`;
  }
  find("form").addEventListener("submit", async (event) => {
    event.preventDefault(); if (!catalog) return;
    const query = find("query").value.trim(), sources = selected();
    if (!query || !sources.length) { showError(!query ? "Enter a public identifier to look up." : "Select at least one application or source."); return; }
    const current = ++generation; controller?.abort(); controller = new AbortController(); const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(25000)]);
    showError(""); find("submit").disabled = true; find("submit").textContent = "Checking selected sources…"; find("form").setAttribute("aria-busy", "true");
    result = null; find("pagination").hidden = true; find("results").replaceChildren(empty("Checking public sources", "Collecting only from the selected public APIs and preparing your search links.")); find("source-status").replaceChildren(); find("search-links").replaceChildren(); find("results-note").textContent = ""; find("result-count").textContent = "Lookup in progress"; find("status").textContent = "Checking selected public sources…";
    try {
      const response = await fetch("/api/osint/lookup", { method: "POST", cache: "no-store", credentials: "same-origin", signal, headers: { "Content-Type": "application/json", "X-SECOPS-Action": "osint-lookup" }, body: JSON.stringify({ type: find("type").value, query, sources }) });
      const payload = await response.json(); if (current !== generation) return;
      if (!response.ok) throw new Error(payload.message || "The lookup could not be completed.");
      result = payload; resultPage = 1; renderResult(); find("results").scrollIntoView({ behavior: "instant", block: "start" });
    } catch (error) {
      if (current !== generation) return;
      showError(error.name === "TimeoutError" ? "The lookup timed out. Try fewer sources or use prepared platform searches." : error.message || "The lookup could not be completed.");
      find("status").textContent = "Lookup could not be completed; no absence of results has been established."; find("result-count").textContent = "Lookup unavailable"; find("results").replaceChildren(empty("Lookup unavailable", "Review the message above and try again."));
    } finally { if (current === generation) { find("submit").disabled = false; find("submit").textContent = "Run public lookup"; find("form").removeAttribute("aria-busy"); } }
  });
  find("type").addEventListener("change", () => { lookupType = find("type").value; clearLookup(); const hint = hints[lookupType]; find("query-label").textContent = hint[0]; find("query").placeholder = hint[1]; find("query-help").textContent = hint[2]; sourceOptions(); });
  find("clear").addEventListener("click", () => { clearLookup(); find("query").focus(); });
  find("previous").addEventListener("click", () => { resultPage--; renderResult(); find("results").scrollIntoView({ block: "start" }); });
  find("next").addEventListener("click", () => { resultPage++; renderResult(); find("results").scrollIntoView({ block: "start" }); });
  find("defaults").addEventListener("click", () => sourceOptions());
  for (const [name, checked] of [["select-all", true], ["select-none", false]]) find(name).addEventListener("click", () => { for (const input of find("sources").querySelectorAll("input")) input.checked = checked && !input.disabled; selectionLabel(); });
  const dialog = find("dialog");
  function openNote(note = {}) {
    editing = { ...note }; opener = document.activeElement;
    find("note-title").textContent = note.id ? "Edit source observation" : "Add source observation";
    for (const [field, value] of [["title-input", note.title], ["url", note.url], ["source", note.source], ["review", note.review || "lead"], ["text", note.notes]]) find(`note-${field}`).value = value || "";
    find("note-error").hidden = true; dialog.showModal(); document.body.classList.add("osint-dialog-open"); find("note-title-input").focus();
  }
  for (const close of document.querySelectorAll("[data-osint-close]")) close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => { if (event.target === dialog) { const box = dialog.getBoundingClientRect(); if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) dialog.close(); } });
  dialog.addEventListener("close", () => { document.body.classList.remove("osint-dialog-open"); (opener?.isConnected ? opener : find("add-note")).focus(); });
  find("add-note").addEventListener("click", () => openNote());
  function persist(message) {
    try { localStorage.setItem(storageKey, JSON.stringify({ version: 1, items: notes })); storageOK = true; }
    catch { storageOK = false; }
    renderNotes(); find("note-status").textContent = storageOK ? message : "Browser storage is unavailable. Notes are kept in this tab for now; export a copy before closing it.";
  }
  function renderNotes() {
    find("note-count").textContent = String(notes.length); find("export").disabled = !notes.length; find("export-md").disabled = !notes.length;
    const grid = find("notes"); grid.replaceChildren();
    for (const note of notes) {
      const card = el("article", "", "osint-card"); card.dataset.osintNote = note.id;
      card.append(el("span", reviews[note.review], "osint-label"), el("h3", note.title), link(note.source, note.url), el("p", note.notes || "No analyst notes added."), el("span", `Source collected: ${date(note.observedAt)} · Saved ${date(note.savedAt)}`, "osint-label"));
      const actions = el("div", "", "osint-actions"); actions.append(button("Edit observation", () => openNote(note)), button("Remove", () => { notes = notes.filter((row) => row.id !== note.id); persist("Source observation removed from this browser notebook."); })); card.append(actions); grid.append(card);
    }
    if (!notes.length) grid.append(empty("No saved source observations", "Save a result or add a source manually. Keep evidence and identity connections separate until you can corroborate them."));
  }
  find("note-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const title = find("note-title-input").value.trim(), url = safeUrl(find("note-url").value.trim()), source = find("note-source").value.trim();
    if (!title || !url || !source || (!editing.id && notes.length >= 100)) { find("note-error").textContent = notes.length >= 100 && !editing.id ? "The notebook holds up to 100 observations. Export and remove observations before adding more." : "Add a title, source name, and complete http:// or https:// URL without login credentials."; find("note-error").hidden = false; return; }
    const stamp = new Date().toISOString();
    const note = { id: editing.id || crypto.randomUUID(), title: title.slice(0,160), url, source: source.slice(0,100), review: find("note-review").value, notes: find("note-text").value.slice(0,3000), observedAt: editing.observedAt || null, savedAt: editing.savedAt || stamp, updatedAt: stamp };
    if (editing.id) notes = notes.map((row) => row.id === note.id ? note : row); else notes.unshift(note);
    persist("Source observation saved in this browser."); dialog.close();
  });
  const md = (text) => String(text).replace(/[\\`*_{}[\]<>#|]/gu, "\\$&");
  function download(markdown = false) {
    const stamp = new Date().toISOString();
    const body = markdown ? `# SEC//OPS · OSINT source notebook\n\nExported ${md(stamp)}\n\nReview status records the analyst's assessment; source matches do not independently establish identity.\n\n` + notes.map((note) => `## ${md(note.title)}\n\nStatus: ${md(reviews[note.review])}\n\nSource: ${md(note.source)}\n\nURL: ${md(note.url)}\n\nCollected: ${md(note.observedAt || "Not recorded")}\n\nSaved: ${md(note.savedAt)}\n\n${md(note.notes)}\n`).join("\n") : JSON.stringify({ schema: 1, exportedAt: stamp, notes }, null, 2);
    const url = URL.createObjectURL(new Blob([body], { type: markdown ? "text/markdown;charset=utf-8" : "application/json" })); const a = document.createElement("a"); a.href = url; a.download = `secops-osint-notebook-${stamp.slice(0,10)}.${markdown ? "md" : "json"}`; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  find("export").addEventListener("click", () => download()); find("export-md").addEventListener("click", () => download(true));
  try {
    const stored = localStorage.getItem(storageKey);
    if (stored) {
      const parsed = JSON.parse(stored);
      if (parsed.version !== 1 || !Array.isArray(parsed.items) || parsed.items.length > 100) throw new Error("Invalid notebook");
      notes = parsed.items.filter((note) => note && typeof note.id === "string" && typeof note.title === "string" && note.title.length <= 160 && safeUrl(note.url) && typeof note.source === "string" && note.source.length <= 100 && Object.hasOwn(reviews,note.review) && typeof note.notes === "string" && note.notes.length <= 3000 && typeof note.savedAt === "string");
    }
  } catch { storageOK = false; find("note-status").textContent = "The saved browser notebook could not be loaded. New observations can still be exported from this tab."; }
  renderNotes();
  fetch("/api/osint/sources", { cache: "no-store", signal: AbortSignal.timeout(10000) }).then((response) => { if (!response.ok) throw new Error(); return response.json(); }).then((payload) => {
    catalog = payload; sourceOptions(); find("submit").disabled = false;
    for (const source of catalog.sources.filter((item) => item.url)) find("docs").append(link(`${source.name} API documentation`, source.url));
  }).catch(() => { find("sources").replaceChildren(empty("Source options unavailable", "Reload the page to load the source catalogue.")); find("selected").textContent = "Source catalogue unavailable."; showError("Source options could not be loaded. Reload this page to try again."); });
})();
