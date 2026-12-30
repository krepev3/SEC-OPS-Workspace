"use strict";

// Navigation, page chrome, and portal export are shared by every page.
(() => {
  const page = document.body.dataset.portalPage || "overview";
  const monthlyView = document.body.dataset.portalView === "monthly-intelligence";
  const navigation = [
    { id: "overview", name: "Overview", url: "/", icon: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>' },
    { id: "tools", name: "Tool directory", url: "/tools.html", icon: '<rect x="3" y="5" width="18" height="15" rx="2"/><path d="M8 5V3h8v2M3 10h18M9 10v3h6v-3"/>' },
    { id: "threat-intelligence", name: "Threat intelligence", url: "/threat-intelligence.html", icon: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="m12 12 6-6M12 3v2M3 12h2M12 19v2M19 12h2"/>' },
    { id: "honeypot", name: "Honeypot project", url: "/honeypot.html", icon: '<path d="m12 2 9 5v10l-9 5-9-5V7l9-5Z"/><path d="m12 7 4.5 2.5v5L12 17l-4.5-2.5v-5L12 7Zm0 5L3 7m9 5 9-5m-9 5v10"/>' },
    { id: "bec", name: "BEC analysis", url: "/bec-analysis.html", icon: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 6 9 7 9-7M16 14v3m0 1v.1"/>' },
    { id: "osint", name: "OSINT", url: "/osint.html", icon: '<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6M10 6v8M6 10h8"/>' },
    { id: "intelligence", name: "Vulnerability intel", url: "/vulnerability-intelligence.html", icon: '<path d="m12 3 8 4v6c0 5-8 8-8 8s-8-3-8-8V7l8-4Z"/><path d="M12 8v5m0 3v.1"/>' }
  ];
  const legacyCategories = ["inventory", "threat-intelligence", "vulnerability-management", "security-operations", "identity-access-management", "governance", "cloud-drive"];
  if (page === "overview") {
    const hash = location.hash.slice(1);
    const route = hash === "osint" ? "/osint.html" : hash === "threat-intelligence" ? "/threat-intelligence.html" :
      legacyCategories.includes(hash) ? `/tools.html#${hash}` :
      hash === "intelligence" ? "/monthly-intelligence.html#intelligence" :
      hash === "cve-lookup" ? "/vulnerability-intelligence.html#cve-lookup" : "";
    if (route) { location.replace(route); return; }
  }
  if (page === "intelligence" && !monthlyView) {
    const routeMonthly = () => {
      if (location.hash !== "#intelligence") return false;
      location.replace("/monthly-intelligence.html#intelligence");
      return true;
    };
    if (routeMonthly()) return;
    window.addEventListener("hashchange", routeMonthly);
  }
  const sidebar = document.querySelector("[data-portal-sidebar]");
  const header = document.querySelector("[data-portal-header]");
  const footer = document.querySelector("[data-portal-footer]");
  const title = page === "maintenance" ? "Administrator maintenance" : monthlyView ? "Monthly intelligence" : navigation.find((item) => item.id === page)?.name || "SEC//OPS";
  if (sidebar) sidebar.innerHTML = `
    <a class="brand" href="/" aria-label="SEC//OPS overview"><span class="portal-brand-mark" aria-hidden="true">S<span>_</span></span><span class="brand-copy"><strong>SEC//OPS</strong><small>Security operations</small></span></a>
    <p class="portal-nav-label">Workspace</p>
    <nav class="portal-nav" aria-label="Main">${navigation.map((item) => `<a href="${item.url}" ${item.id === page ? `aria-current="${monthlyView ? "location" : "page"}"` : ""}><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">${item.icon}</svg><span>${item.name}</span>${item.id === page ? '<i aria-hidden="true"></i>' : ""}</a>`).join("")}</nav>
    <div class="portal-sidebar-footer"><span class="portal-local-label"><i></i> Local workspace</span><p>Security tools, intelligence,<br>and operator access.</p><button class="portal-button portal-export" type="button" data-backup-download><span aria-hidden="true">↓</span><span data-backup-label>Export portal</span></button></div>`;
  if (header) header.innerHTML = `<p class="portal-breadcrumb"><a href="/">SEC//OPS</a><span aria-hidden="true">/</span>${monthlyView ? '<a href="/vulnerability-intelligence.html">Vulnerability intel</a><span aria-hidden="true">/</span>' : ""}<span>${title}</span></p><div class="portal-header-meta"><span data-portal-date></span><time data-portal-clock></time><span class="portal-timezone">MYT</span><button class="portal-signout" type="button" data-portal-logout>Sign out</button></div>`;
  if (footer) footer.innerHTML = `<p><strong>SEC//OPS</strong><span>Security operations workspace</span></p><div><a href="/maintenance.html">Administrator maintenance</a><button type="button" data-backup-download><span data-backup-label>Export portal</span> ↓</button><a href="#main-content">Back to top ↑</a></div>`;

  function setStatus(message, isError = false) {
    const status = document.getElementById("launcher-status");
    if (!status) return;
    status.hidden = false;
    status.dataset.state = isError ? "error" : "ready";
    const text = status.querySelector(".launcher-status__message") || status;
    text.textContent = message;
  }
  window.SECOPS = Object.freeze({ setStatus });

  function updateClock() {
    const now = new Date();
    const clock = document.querySelector("[data-portal-clock]");
    if (clock) {
      clock.textContent = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", hour: "2-digit", minute: "2-digit", hour12: false }).format(now);
      clock.dateTime = now.toISOString();
    }
    const date = document.querySelector("[data-portal-date]");
    if (date) date.textContent = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kuala_Lumpur", day: "numeric", month: "short", year: "numeric" }).format(now);
  }
  updateClock();
  window.setInterval(updateClock, 30000);

  let exporting = false;
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-backup-download]");
    if (!button || exporting) return;
    exporting = true;
    const buttons = [...document.querySelectorAll("[data-backup-download]")];
    for (const item of buttons) { item.disabled = true; item.querySelector("[data-backup-label]").textContent = "Creating export…"; }
    setStatus("Creating a portal ZIP export…");
    try {
      const response = await fetch("/api/portal-backup/create", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-SECOPS-Action": "portal-backup-create" },
        body: JSON.stringify({ action: "create" })
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || !payload.downloadUrl || !payload.filename) throw new Error(payload.message || "Portal export could not be created.");
      const url = new URL(payload.downloadUrl, location.href);
      if (url.origin !== location.origin || !/^\/secops-portal-backup-[\w-]+\.zip$/.test(url.pathname)) throw new Error("The export returned an invalid download address.");
      const download = document.createElement("a");
      download.href = url.href; download.download = payload.filename; download.hidden = true;
      document.body.append(download); download.click(); download.remove();
      setStatus(`${payload.filename} is ready to download.`);
    } catch (error) { setStatus(error.message || "Portal export could not be created.", true); }
    finally {
      exporting = false;
      for (const item of buttons) { item.disabled = false; item.querySelector("[data-backup-label]").textContent = "Export portal"; }
    }
  });
})();

// Server-side sessions protect the content; this keeps expired and restored tabs in sync.
(() => {
  const originalFetch = window.fetch.bind(window);
  const channel = 'BroadcastChannel' in window ? new BroadcastChannel('secops-session') : null;
  let leaving = false, checking = false;
  function lock() {
    if (leaving) return; leaving = true;
    const next = location.pathname+location.search+location.hash;
    document.body.style.visibility = 'hidden';
    location.replace('/login.html?next='+encodeURIComponent(next));
  }
  window.fetch = async (input, init) => {
    const response = await originalFetch(input, init);
    const url = new URL(input instanceof Request ? input.url : input, location.href);
    if (response.status === 401 && url.origin === location.origin && url.pathname.startsWith('/api/') && !['/api/admin/login','/api/admin/logout'].includes(url.pathname)) lock();
    return response;
  };
  async function check() {
    if (checking || leaving || document.hidden) return; checking = true;
    try {
      const response = await originalFetch('/api/admin/session',{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(10000)});
      if (!response.ok || !(await response.json()).authenticated) { lock(); return; }
      document.body.style.visibility = '';
    } catch { lock(); }
    finally { checking = false; }
  }
  for (const button of document.querySelectorAll('[data-portal-logout]')) button.addEventListener('click',async()=>{
    button.disabled = true;
    try {
      const response = await originalFetch('/api/admin/logout',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-SECOPS-Action':'admin-logout'},body:'{}',signal:AbortSignal.timeout(10000)});
      if (!response.ok) throw new Error(); channel?.postMessage('signed-out'); lock();
    } catch { button.disabled = false; window.SECOPS?.setStatus('Sign out could not be confirmed. Check your connection and try again.',true); }
  });
  if (channel) channel.onmessage = event => { if (event.data === 'signed-out') lock(); };
  window.addEventListener('pagehide',()=>{document.body.style.visibility='hidden';});
  window.addEventListener('pageshow',()=>{void check();});
  document.addEventListener('visibilitychange',()=>{if (!document.hidden) {document.body.style.visibility='hidden';void check();}});
  window.setInterval(()=>void check(),30000);
})();
