"use strict";
(() => {
  const find = (name) => document.querySelector(`[data-admin-${name}]`), toolFind = (name) => document.querySelector(`[data-tool-link-${name}]`);
  const text = (tag, value = "", className = "") => { const node = document.createElement(tag); node.textContent = value; node.className = className; return node; };
  let data = null, editing = null, saving = false, opener = null, loading = false;
  const dialog = toolFind("dialog"), form = dialog.querySelector("form"), input = toolFind("url"), passwordDialog = find("password-dialog");
  function locked() { data = null; find("cards").replaceChildren(); clearIntegration(); if (dialog.open) dialog.close(); if (passwordDialog.open) passwordDialog.close(); location.replace("/maintenance.html"); }
  async function request(path, options = {}) { const response = await fetch(path, { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(15000), ...options }); const payload = await response.json(); if (response.status === 401 && !path.endsWith("/password")) { locked(); throw new Error("Administrator session expired. Sign in again."); } if (!response.ok) throw new Error(payload.message || "The request could not be completed."); return payload; }
  const post = (path, action, body) => request(path, { method: "POST", headers: { "Content-Type": "application/json", "X-SECOPS-Action": action }, body: JSON.stringify(body) });
  const validUrl = (value) => { try { const url = new URL(value); return value.length <= 4096 && !/[\s\\\x00-\x1f\x7f]/u.test(value) && ["http:", "https:"].includes(url.protocol) && url.hostname && !url.username && !url.password; } catch { return false; } };
  function status(message, error = false) { find("status").textContent = message; find("status").dataset.state = error ? "error" : "ready"; }
  function render() {
    if (!data) return;
    const query = find("search").value.trim().toLocaleLowerCase(), selected = find("category").value; const root = find("cards"); root.replaceChildren(); let count = 0;
    for (const category of data.categories) {
      if (selected && selected !== category.id) continue;
      const tools = data.tools.filter((tool) => tool.category === category.id && `${tool.name} ${tool.description} ${category.name} ${data.links[tool.id] || tool.url}`.toLocaleLowerCase().includes(query));
      if (!tools.length) continue; count += tools.length;
      const section = text("section", "", "portal-section"), heading = text("div", "", "section-title"); heading.append(text("h2", category.name), text("span", `${tools.length} cards`, "section-subtitle")); section.append(heading);
      const grid = text("div", "", "directory-grid");
      for (const tool of tools) {
        const card = text("article", "", "directory-card"); card.dataset.toolId = tool.id;
        const top = text("div", "", "directory-card__top"); top.append(text("span", tool.monogram, "directory-card__icon"), text("span", tool.access, "directory-card__access"));
        card.append(top, text("h3", tool.name), text("p", tool.description), text("div", data.links[tool.id] || tool.url, "admin-card-url"));
        const settings = text("div", "", "directory-card__settings"); settings.append(text("span", tool.access === "SEC//OPS" ? "Portal page · fixed destination" : data.links[tool.id] === tool.url ? "Default URL" : "Custom URL", "directory-card__url-state"));
        if (tool.access !== "SEC//OPS") { const button = text("button", "Edit URL", "directory-card__edit"); button.type = "button"; button.dataset.toolEdit = tool.id; button.setAttribute("aria-label", `Edit URL for ${tool.name}`); button.addEventListener("click", () => open(tool, button)); settings.append(button); }
        card.append(settings); grid.append(card);
      }
      section.append(grid); root.append(section);
    }
    if (!count) root.append(text("p", "No maintenance cards match your search.", "portal-section"));
  }
  async function load() {
    if (loading || saving) return; loading = true;
    try { data = await request("/api/admin/tools"); const selected = find("category").value; find("category").replaceChildren(new Option("All categories", "")); for (const category of data.categories) find("category").add(new Option(category.name, category.id)); find("category").value = selected; render(); status(`${data.tools.length} maintenance cards · ${data.tools.filter((tool) => tool.access !== "SEC//OPS").length} editable tool URLs.`); void loadIntegration(); }
    catch (error) { status(error.message, true); }
    finally { loading = false; }
  }
  async function session() { try { const data = await request("/api/admin/session"); if (!data.authenticated) { locked(); return; } find("session").textContent = `Session expires ${new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", hour: "2-digit", minute: "2-digit", hour12: false }).format(new Date(data.expiresAt * 1000))} MYT`; } catch { status("Session could not be verified. Reload before making changes.", true); find("cards").replaceChildren(); data = null; clearIntegration(); } }
  function open(tool, button) { if (saving) return; editing = { tool, previousUrl: data.links[tool.id] }; opener = button; toolFind("name").textContent = tool.name; toolFind("default").textContent = tool.url; input.value = editing.previousUrl; toolFind("error").hidden = true; dialog.showModal(); document.body.classList.add("tool-link-dialog-open"); input.focus(); input.select(); }
  function busy(value) { saving = value; for (const control of dialog.querySelectorAll("button,input")) control.disabled = value; toolFind("save").textContent = value ? "Saving…" : "Save URL"; }
  async function save(reset = false) {
    if (!editing || saving) return;
    const value = reset ? null : input.value.trim(); if (value !== null && !validUrl(value)) { toolFind("error").textContent = "Use a complete http:// or https:// URL without spaces or login credentials."; toolFind("error").hidden = false; return; }
    busy(true); const current = editing;
    try { const result = await post("/api/tool-links", "tool-link-update", { toolId: current.tool.id, url: value, previousUrl: current.previousUrl }); data.links = result.links; render(); busy(false); dialog.close(); status(`${current.tool.name}: ${reset ? "default URL restored" : "URL saved"} across SEC//OPS.`); }
    catch (error) { toolFind("error").textContent = error.message; toolFind("error").hidden = false; busy(false); }
  }
  form.addEventListener("submit", (event) => { event.preventDefault(); void save(); }); toolFind("restore").addEventListener("click", () => void save(true));
  for (const button of dialog.querySelectorAll("[data-tool-link-close]")) button.addEventListener("click", () => { if (!saving) dialog.close(); });
  dialog.addEventListener("cancel", (event) => { if (saving) event.preventDefault(); });
  dialog.addEventListener("close", () => { document.body.classList.remove("tool-link-dialog-open"); const replacement = editing && document.querySelector(`[data-tool-edit="${editing.tool.id}"]`); (replacement || opener || find("search"))?.focus(); editing = null; input.value = ""; });
  for (const modal of [dialog, passwordDialog]) modal.addEventListener("click", (event) => { if (event.target === modal) { const bounds = modal.getBoundingClientRect(); if (!saving && (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom)) modal.close(); } });
  find("search").addEventListener("input", render); find("category").addEventListener("change", render); find("refresh").addEventListener("click", load);
  find("logout").addEventListener("click", async () => { try { await post("/api/admin/logout", "admin-logout", {}); locked(); } catch (error) { status(error.message, true); } });
  find("change-password").addEventListener("click", () => { find("password-form").reset(); find("password-message").textContent = ""; passwordDialog.showModal(); find("current").focus(); });
  for (const button of document.querySelectorAll("[data-admin-password-close]")) button.addEventListener("click", () => passwordDialog.close());
  passwordDialog.addEventListener("close", () => { find("password-form").reset(); find("change-password").focus(); });
  find("password-form").addEventListener("submit", async (event) => { event.preventDefault(); if (find("new").value !== find("confirm").value) { find("password-message").textContent = "New passwords do not match."; return; } find("password-save").disabled = true; try { await post("/api/admin/password", "admin-password", { currentPassword: find("current").value, newPassword: find("new").value }); passwordDialog.close(); status("Administrator password changed. Other sessions have been signed out."); await session(); } catch (error) { find("password-message").textContent = error.message; } finally { find("password-save").disabled = false; } });
  const integrations = new Map([['shodan', { label: 'Shodan', pattern: /^[A-Za-z0-9_-]{16,128}$/u, value: null, busy: false }], ['hibp', { label: 'HIBP', pattern: /^[a-fA-F0-9]{32}$/u, value: null, busy: false }], ['virustotal', { label: 'VirusTotal', pattern: /^[a-fA-F0-9]{64}$/u, value: null, busy: false }]]);
  function providerMessage(provider, message, error = false) { find(`${provider}-message`).textContent = message; find(`${provider}-message`).dataset.state = error ? 'error' : 'ready'; }
  function providerControls(provider) { const state = integrations.get(provider); const busy = [...integrations.values()].some((item) => item.busy); find(`${provider}-key`).disabled = busy || !state.value; find(`${provider}-save`).disabled = busy || !state.value; for (const name of ['test', 'remove']) find(`${provider}-${name}`).disabled = busy || !state.value?.configured; }
  function refreshIntegrationControls() { for (const provider of integrations.keys()) providerControls(provider); }
  function clearIntegration() { for (const [provider, state] of integrations) { state.value = null; find(`${provider}-key`).value = ''; find(`${provider}-state`).textContent = 'Settings unavailable'; providerMessage(provider, 'Reload settings to verify administrator access.', true); providerControls(provider); } }
  function renderIntegration(payload) { for (const [provider, state] of integrations) { state.value = payload[provider]; find(`${provider}-state`).textContent = `${state.label} · ${state.value.configured ? 'Key saved' : 'Not configured'}`; providerControls(provider); } }
  async function loadIntegration() { if ([...integrations.values()].some((state) => state.busy)) return; try { renderIntegration(await request('/api/admin/integrations')); for (const [provider, state] of integrations) providerMessage(provider, state.value.configured ? 'API key saved. Use Test connection to verify account access.' : `Add your ${state.label} API key to enable this integration.`); } catch (error) { clearIntegration(); for (const provider of integrations.keys()) providerMessage(provider, error.message, true); } }
  async function changeIntegration(provider, remove = false) {
    const state = integrations.get(provider); if ([...integrations.values()].some((item) => item.busy) || !state.value) return;
    const key = remove ? null : find(`${provider}-key`).value.trim();
    if (!remove && !state.pattern.test(key)) { providerMessage(provider, `Enter a valid ${state.label} API key before saving.`, true); return; }
    state.busy = true; refreshIntegrationControls();
    try { renderIntegration(await post(`/api/admin/integrations/${provider}`, `${provider}-settings`, { apiKey: key, previousRevision: state.value.revision })); providerMessage(provider, remove ? 'API key removed. This integration is disabled.' : 'API key saved. Select Test connection to verify account access.'); }
    catch (error) { providerMessage(provider, error.message, true); }
    finally { find(`${provider}-key`).value = ''; state.busy = false; refreshIntegrationControls(); }
  }
  for (const [provider, state] of integrations) {
    find(`${provider}-form`).addEventListener('submit', (event) => { event.preventDefault(); void changeIntegration(provider); });
    find(`${provider}-remove`).addEventListener('click', () => void changeIntegration(provider, true));
    find(`${provider}-test`).addEventListener('click', async () => { if ([...integrations.values()].some((item) => item.busy) || !state.value?.configured) return; state.busy = true; refreshIntegrationControls(); providerMessage(provider, `Checking the saved key with ${state.label}…`); try { const result = await post(`/api/admin/integrations/${provider}/test`, `${provider}-test`, {}); providerMessage(provider, provider === 'virustotal' ? `Connected · ${result.message}${result.cached ? ' Cached report used.' : ''}` : `Connected · Plan: ${result.plan || 'Not supplied'} · ${provider === 'hibp' ? `Requests per minute: ${result.rpm ?? 'Not supplied'}` : `Query credits: ${result.queryCredits ?? 'Not supplied'}`}.`); } catch (error) { providerMessage(provider, error.message, true); } finally { state.busy = false; refreshIntegrationControls(); } });
  }
  function clearKeyInputs() { for (const provider of integrations.keys()) find(`${provider}-key`).value = ''; }
  window.addEventListener('pagehide', clearKeyInputs);
  window.addEventListener("pageshow", () => { void session(); void load(); }); document.addEventListener("visibilitychange", () => { if (!document.hidden) { void session(); void load(); } else { clearKeyInputs(); } }); window.setInterval(() => { if (!document.hidden) void session(); }, 30000);
})();
