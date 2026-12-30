"use strict";
(() => {
  const find = (name) => document.querySelector(`[data-bec-${name}]`);
  const el = (tag, value = "", className = "") => { const node = document.createElement(tag); node.textContent = value; node.className = className; return node; };
  const date = (value) => { const stamp = new Date(value || ""); return Number.isFinite(stamp.getTime()) ? new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", dateStyle: "medium", timeStyle: "short" }).format(stamp) + " MYT" : "Not supplied"; };
  const dialogs = { analysis: find("analysis-dialog"), breach: find("breach-dialog") };
  let generation = 0, analyzing = false, checking = false, configured = false, analysisController = null;
  let openers = {};
  function message(name, value, error = false) { find(name).textContent = value; find(name).dataset.state = error ? "error" : "ready"; }
  function show(kind) { openers[kind] = find(kind === "analysis" ? "analyze" : "breach-submit"); if (!dialogs[kind].open) dialogs[kind].showModal(); }
  for (const [kind, dialog] of Object.entries(dialogs)) {
    find(`${kind}-close`).addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => { (openers[kind]?.isConnected ? openers[kind] : find(kind === "analysis" ? "analyze" : "breach-submit")).focus(); });
    dialog.addEventListener("click", (event) => { if (event.target !== dialog) return; const bounds = dialog.getBoundingClientRect(); if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) dialog.close(); });
  }
  async function post(path, action, body, signal) {
    const response = await fetch(path, { method: "POST", cache: "no-store", credentials: "same-origin", signal: signal || AbortSignal.timeout(20000), headers: { "Content-Type": "application/json", "X-SECOPS-Action": action }, body: JSON.stringify(body) });
    const payload = await response.json();
    if (!response.ok) { const error = new Error(payload.message || "The request could not be completed."); error.state = payload.state; error.retryAfter = payload.retryAfter; throw error; }
    return payload;
  }
  function section(root, title) { const item = el("section", "", "bec-dialog-section"); item.append(el("h3", title)); root.append(item); return item; }
  function outcome(root, title, detail, level = "limited") { const item = el("div", "", "bec-outcome"); item.dataset.level = level; item.append(el("h3", title), el("p", detail)); root.append(item); return item; }
  function exportButton(root, data, name) {
    const button = el("button", "Download report", "portal-button"); button.type = "button";
    button.addEventListener("click", () => { const url = URL.createObjectURL(new Blob([JSON.stringify({ schema: 1, ...data }, null, 2)], { type: "application/json" })); const a = el("a"); a.href = url; a.download = `secops-${name}-${new Date().toISOString().slice(0, 10)}.json`; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); });
    const actions = el("div", "", "bec-actions"); actions.append(button); root.append(actions);
  }
  function renderAnalysis(data) {
    const root = find("analysis-result"); root.replaceChildren();
    outcome(root, data.summary, data.notice, data.priority);
    const summary = section(root, "Message context"), metadata = el("dl", "", "bec-metadata");
    metadata.append(el("dt", "Subject"), el("dd", data.subject), el("dt", "Analyzed"), el("dd", date(data.checkedAt)), el("dt", "Expected domain"), el("dd", data.expectedDomain || "Not supplied"));
    for (const field of ["From", "Reply-To", "Return-Path", "To"]) metadata.append(el("dt", field), el("dd", data.identities[field].map((row) => `${row.name ? row.name + " · " : ""}${row.email}`).join(", ") || "Not available"));
    summary.append(metadata);
    const findings = section(root, `Review findings (${data.findings.length})`);
    for (const row of data.findings) { const item = el("article", "", "bec-finding"); item.dataset.level = row.level; item.append(el("h4", row.title), el("p", row.evidence, "bec-evidence"), el("p", row.detail)); findings.append(item); }
    if (!data.findings.length) findings.append(el("p", "The available rules found no matching review signals. This does not establish that the message is safe."));
    const auth = section(root, "Reported SPF, DKIM & DMARC"); auth.append(el("p", "Values below are claims in the supplied headers. SEC//OPS does not independently verify the receiving gateway, SPF, DKIM signatures or DMARC. Passing values do not exclude account compromise."));
    for (const row of data.authentication) {
      const item = el("div", "", "bec-auth"), values = el("div", "", "bec-auth-values");
      item.append(el("strong", `${row.authservId || "Unknown authserv-id"}${row.selectedGateway ? " · Matches the gateway you entered" : ""}`));
      for (const method of ["spf", "dkim", "dmarc"]) { const reported = row.methods[method]; const value = el("span", `${method.toUpperCase()}: ${reported.join(", ") || "Not reported"}`, "bec-auth-value"); value.dataset.failed = String(reported.some((result) => ["fail", "softfail", "permerror", "policy"].includes(result))); values.append(value); }
      item.append(values); auth.append(item);
    }
    if (!data.authentication.length) auth.append(el("p", "No Authentication-Results header was available."));
    const indicators = section(root, "Link destinations · defanged"); indicators.append(el("p", "Hostnames only. Paths, queries and fragments are omitted, and destinations have not been visited."));
    const hosts = el("div", "", "bec-indicators"); for (const row of data.indicators) hosts.append(el("code", row.display)); indicators.append(hosts);
    if (!data.indicators.length) indicators.append(el("p", "No HTTP(S) destinations extracted from the supported text."));
    const attachments = section(root, `Attachments & other parts (${data.attachments.length} listed)`); const list = el("ul"); for (const row of data.attachments) list.append(el("li", `${row.name} · ${row.type} · Contents not scanned`)); attachments.append(list);
    if (!data.attachments.length) attachments.append(el("p", "No attachment metadata extracted from the supplied content."));
    const gaps = section(root, "Coverage & missing evidence"), gapList = el("ul"); for (const gap of data.gaps) gapList.append(el("li", gap)); gaps.append(gapList);
    exportButton(root, data, "bec-analysis");
  }
  find("form").addEventListener("submit", async (event) => {
    event.preventDefault(); if (analyzing) return;
    const rawEmail = find("message").value;
    if (!rawEmail.trim() || new TextEncoder().encode(rawEmail).length > 512 * 1024) { message("message-status", "Use an email up to 512 KiB.", true); return; }
    analyzing = true; const current = ++generation; analysisController = new AbortController(); find("analyze").disabled = true; find("analyze").textContent = "Analyzing…"; message("message-status", "Reviewing supplied headers and text…");
    try { const data = await post("/api/bec/analyze", "bec-analyze", { rawEmail, expectedDomain: find("domain").value.trim(), gateway: find("gateway").value.trim() }, AbortSignal.any([analysisController.signal, AbortSignal.timeout(20000)])); if (current !== generation) return; renderAnalysis(data); message("message-status", "Analysis complete. Findings are open in the popup."); show("analysis"); }
    catch (error) { if (current !== generation) return; message("message-status", error.name === "TimeoutError" ? "Analysis timed out. Try a smaller message." : error.message || "Analysis could not be completed.", true); }
    finally { if (current === generation) { analyzing = false; find("analyze").disabled = false; find("analyze").textContent = "Analyze email"; } }
  });
  find("file").addEventListener("change", async () => { const file = find("file").files[0]; if (!file) return; if (file.size > 512 * 1024 || !/\.(eml|txt)$/iu.test(file.name)) { message("message-status", "Choose an .eml or .txt file up to 512 KiB.", true); find("file").value = ""; return; } try { const content = await file.text(); if (content.includes("\0")) throw new Error(); find("message").value = content; find("file-status").textContent = `${file.name} · ${Math.ceil(file.size / 1024)} KiB loaded`; message("message-status", "Email loaded. Select Analyze email to review it."); } catch { message("message-status", "This file could not be loaded as email text.", true); } });
  find("clear").addEventListener("click", () => { generation++; analysisController?.abort(); analyzing = false; find("analyze").disabled = false; find("analyze").textContent = "Analyze email"; find("form").reset(); find("file-status").textContent = "Up to 512 KiB · .eml or .txt"; find("analysis-result").replaceChildren(); message("message-status", "Message and analysis cleared."); find("message").focus(); });
  function renderBreaches(data) {
    const root = find("breach-result"); root.replaceChildren();
    outcome(root, data.state === "found" ? `${data.count} breach record${data.count === 1 ? "" : "s"} returned` : "No publicly disclosable breach records returned", data.notice, data.state === "found" ? "review" : "limited");
    root.append(el("p", `${data.email} · Checked ${date(data.checkedAt)}${data.cached ? " · Cached for up to 5 minutes" : ""}`));
    const grid = el("div", "", "bec-breach-grid");
    for (const row of data.breaches) { const card = el("article", "", "bec-breach-item"); card.append(el("h4", row.title), el("p", `${row.domain || "Domain not supplied"} · Breach date: ${row.breachDate || "Not supplied"}`), el("p", `Exposed data categories: ${row.dataClasses.join(", ") || "Not supplied"}`, "bec-data-classes")); const flags = [row.verified === true ? "Verified by HIBP" : row.verified === false ? "Unverified breach" : "Verification not supplied", row.spamList ? "Spam list" : "", row.fabricated ? "Flagged as fabricated" : "", row.stealerLog ? "Stealer-log record" : ""].filter(Boolean); card.append(el("p", flags.join(" · "))); grid.append(card); }
    root.append(grid); if (data.displayed < data.count) root.append(el("p", `Showing ${data.displayed} of ${data.count} returned records.`));
    const source = el("a", "Source: Have I Been Pwned", "text-link"); source.href = "https://haveibeenpwned.com/"; source.target = "_blank"; source.rel = "noopener noreferrer"; root.append(source); exportButton(root, data, "breach-context");
  }
  find("breach-form").addEventListener("submit", async (event) => {
    event.preventDefault(); if (checking || !configured) return; checking = true; find("breach-submit").disabled = true; message("breach-status", "Checking this address with HIBP…");
    try { const data = await post("/api/bec/breach-check", "hibp-lookup", { email: find("email").value.trim() }); renderBreaches(data); message("breach-status", "Breach check complete. Results are open in the popup."); show("breach"); }
    catch (error) { const root = find("breach-result"); root.replaceChildren(); outcome(root, "Breach exposure could not be checked", (error.message || "HIBP is unavailable.") + (error.retryAfter ? ` Retry in ${error.retryAfter} seconds.` : "")); root.append(el("p", "No absence of breach exposure has been established. Email analysis remains available separately.")); message("breach-status", error.message, true); show("breach"); }
    finally { checking = false; find("breach-submit").disabled = !configured; }
  });
  async function integrationStatus() { try { const response = await fetch("/api/bec/status", { cache: "no-store", signal: AbortSignal.timeout(10000) }); if (!response.ok) throw new Error(); const data = await response.json(); configured = data.hibpConfigured === true; find("hibp-state").textContent = configured ? "API key configured · On-demand lookup" : "Not configured · Add a HIBP API key in Maintenance"; find("hibp-state").dataset.state = configured ? "ready" : "unavailable"; } catch { configured = false; find("hibp-state").textContent = "Integration status unavailable · Reload to check"; find("hibp-state").dataset.state = "unavailable"; } find("breach-submit").disabled = checking || !configured; }
  window.addEventListener("pageshow", () => void integrationStatus()); document.addEventListener("visibilitychange", () => { if (!document.hidden) void integrationStatus(); });
})();
