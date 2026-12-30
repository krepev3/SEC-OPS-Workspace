"use strict";

// Public tool access is read-only. URL administration lives on the protected maintenance page.
(() => {
  const catalog = window.SECOPS_CATALOG;
  if (!catalog) return;
  const sections = document.querySelector("[data-tool-sections]"), quick = document.querySelector("[data-quick-tools]"), groups = document.querySelectorAll("[data-threat-tools]");
  const search = document.querySelector("[data-tool-search]"), access = document.querySelector("[data-tool-access]"), categories = document.querySelector("[data-tool-categories]");
  const status = document.querySelector("[data-tool-links-status]"), message = document.querySelector("[data-tool-links-message]"), retry = document.querySelector("[data-tool-links-retry]");
  const editable = catalog.tools.filter((tool) => tool.access !== "SEC//OPS");
  const text = (tag, value = "", className = "") => { const node = document.createElement(tag); node.textContent = value; node.className = className; return node; };
  const normalize = (value) => value.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
  let links = {}, ready = false, loading = false, selected = catalog.categories.some((item) => item.id === location.hash.slice(1)) ? location.hash.slice(1) : "";
  const urlFor = (tool) => links[tool.id] ?? tool.url;
  function validUrl(value) { try { const url = new URL(value); return typeof value === "string" && value.length <= 4096 && !/[\s\\\x00-\x1f\x7f]/u.test(value) && ["http:", "https:"].includes(url.protocol) && url.hostname && !url.username && !url.password; } catch { return false; } }
  function row(tool) {
    const destination = new URL(urlFor(tool), location.href), available = ready || tool.access === "SEC//OPS";
    const item = text("a", "", "tool-row"); item.dataset.toolId = tool.id; item.dataset.toolLink = tool.id;
    if (available) { item.href = destination.href; if (destination.origin !== location.origin) { item.target = "_blank"; item.rel = "noopener noreferrer"; } }
    else item.setAttribute("aria-disabled", "true");
    const copy = text("span", "", "tool-row__copy"); copy.append(text("strong", tool.name), text("span", tool.description));
    item.append(text("span", tool.monogram, "tool-row__icon"), copy, text("span", tool.access, "tool-row__access"), text("span", available ? "Open" : "Loading", "tool-row__open"));
    return item;
  }
  function renderDirectory() {
    if (!sections) return;
    const words = normalize(search.value).split(" ").filter(Boolean); let count = 0; sections.replaceChildren();
    for (const button of categories.children) button.setAttribute("aria-pressed", String(button.dataset.toolCategory === selected));
    for (const category of catalog.categories) {
      if (selected && selected !== category.id) continue;
      const tools = catalog.tools.filter((tool) => tool.category === category.id && (!access.value || tool.access === access.value) && words.every((word) => normalize(`${tool.name} ${tool.description} ${category.name} ${ready ? urlFor(tool) : ""}`).includes(word)));
      if (!tools.length) continue; count += tools.length;
      const section = text("section", "", "portal-section directory-section"); section.id = category.id; section.setAttribute("aria-labelledby", `directory-${category.id}-title`);
      const heading = text("div", "", "directory-section__heading"), copy = text("div"), title = text("h2", category.name); title.id = `directory-${category.id}-title`;
      copy.append(title, text("p", category.description)); heading.append(copy, text("span", `${tools.length} ${tools.length === 1 ? "resource" : "resources"}`, "directory-section__count")); section.append(heading);
      if (category.page) { const hub = text("a", "Open Threat intelligence workspace", "text-link tool-workspace-link"); hub.href = category.page; section.append(hub); }
      const list = text("div", "", "tool-list"); for (const tool of tools) list.append(row(tool)); section.append(list); sections.append(section);
    }
    document.querySelector("[data-tool-result-count]").textContent = `${count} of ${catalog.tools.length} tools and resources${selected ? ` · ${catalog.categories.find((item) => item.id === selected).name}` : " · All categories"}`;
    document.querySelector("[data-tool-empty]").hidden = count > 0;
  }
  function render() {
    renderDirectory();
    if (quick) { quick.classList.add("tool-list"); quick.classList.remove("directory-grid", "quick-access-grid"); quick.replaceChildren(); for (const id of quick.dataset.quickTools.split(",")) { const tool = catalog.tools.find((item) => item.id === id); if (tool) quick.append(row(tool)); } }
    for (const group of groups) { group.classList.add("tool-list"); group.classList.remove("directory-grid"); group.replaceChildren(); for (const id of group.dataset.threatTools.split(",")) { const tool = catalog.tools.find((item) => item.id === id); if (tool) { const item = row(tool); item.id = tool.id; group.append(item); } } }
  }
  async function load() {
    if (loading) return; loading = true; if (retry) retry.disabled = true;
    try {
      const response = await fetch("/api/tool-links", { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(10000) }); if (!response.ok) throw new Error(); const payload = await response.json();
      if (!payload?.links || editable.some((tool) => !Object.hasOwn(payload.links, tool.id) || !validUrl(payload.links[tool.id]))) throw new Error();
      const changed = !ready || JSON.stringify(links) !== JSON.stringify(payload.links); links = payload.links; ready = true; if (changed) render();
      if (message) message.textContent = "Tool access is read-only. Administrators manage destinations in Maintenance."; if (status) status.dataset.state = "ready"; if (retry) retry.hidden = true;
    } catch { if (message) message.textContent = ready ? "Saved addresses could not refresh. Showing the last loaded links." : "Saved addresses are unavailable. Retry to open tools."; if (status) status.dataset.state = "error"; if (retry) retry.hidden = false; }
    finally { loading = false; if (retry) retry.disabled = false; }
  }
  for (const node of document.querySelectorAll("[data-catalog-total]")) node.textContent = String(catalog.tools.length);
  for (const node of document.querySelectorAll("[data-threat-total]")) node.textContent = String(catalog.tools.filter((tool) => tool.category === "threat-intelligence").length);
  if (sections) {
    for (const category of [{ id: "", name: "All tools" }, ...catalog.categories]) { const button = text("button", category.name, "category-filter"); button.type = "button"; button.dataset.toolCategory = category.id; button.addEventListener("click", () => { selected = category.id; history.pushState(null, "", location.pathname + (selected ? `#${selected}` : "")); renderDirectory(); }); categories.append(button); }
    search.addEventListener("input", renderDirectory); access.addEventListener("change", renderDirectory);
    for (const button of document.querySelectorAll("[data-tool-reset]")) button.addEventListener("click", () => { search.value = ""; access.value = ""; selected = ""; history.pushState(null, "", location.pathname); renderDirectory(); search.focus(); });
    const readLocation = () => { selected = catalog.categories.some((item) => item.id === location.hash.slice(1)) ? location.hash.slice(1) : ""; renderDirectory(); };
    window.addEventListener("popstate", readLocation); window.addEventListener("hashchange", readLocation);
  }
  function scrollToTool() { if (groups.length) document.getElementById(location.hash.slice(1))?.scrollIntoView({ block: "start" }); }
  retry?.addEventListener("click", load); document.addEventListener("visibilitychange", () => { if (!document.hidden) void load(); }); window.setInterval(() => { if (!document.hidden) void load(); }, 60000); window.addEventListener("hashchange", scrollToTool);
  render(); scrollToTool(); void load();
})();
