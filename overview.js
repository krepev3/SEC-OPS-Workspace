"use strict";

(() => {
  const overview = document.querySelector("[data-overview]");
  if (!overview) return;

  const buttons = [...overview.querySelectorAll("[data-overview-card]")];
  const refreshButton = overview.querySelector("[data-overview-refresh]");
  const updated = overview.querySelector("[data-overview-updated]");
  const details = overview.querySelector("#overview-details");
  const rows = overview.querySelector("[data-overview-rows]");
  const hint = overview.querySelector("[data-overview-hint]");
  const labels = { ok: "Ready", warning: "Review", error: "Action needed", unknown: "Unknown" };
  const titles = { services: "Services", host: "Host", terminals: "Terminals", backups: "Backups", https: "HTTPS" };
  const dateFormat = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kuala_Lumpur", day: "2-digit", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });
  let snapshot = null;
  let selected = null;
  let busy = false;
  let stale = false;
  let timer;

  function formatDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "Date unavailable" : `${dateFormat.format(date)} MYT`;
  }

  function renderDetails() {
    details.hidden = !selected;
    if (!selected) return;
    overview.querySelector("[data-overview-details-title]").textContent = `${titles[selected]} details`;
    overview.querySelector("[data-overview-workspace-link]").hidden = selected !== "terminals";
    rows.replaceChildren();
    const reading = snapshot?.cards[selected];
    for (const item of reading?.rows || []) {
      const row = document.createElement("div");
      const term = document.createElement("dt");
      const definition = document.createElement("dd");
      term.textContent = item.label;
      definition.textContent = [item.value, item.timestamp ? formatDate(item.timestamp) : ""].filter(Boolean).join(" · ");
      row.dataset.state = stale ? "unknown" : (item.state || "unknown");
      row.append(term, definition);
      rows.append(row);
    }
    const message = reading?.hint || "Waiting for a status reading. Use Refresh status to retry if needed.";
    hint.textContent = stale && reading ? `These are the last available readings. ${message}` : message;
  }

  for (const button of buttons) {
    button.addEventListener("click", () => {
      selected = selected === button.dataset.overviewCard ? null : button.dataset.overviewCard;
      for (const item of buttons) {
        const expanded = item.dataset.overviewCard === selected;
        item.setAttribute("aria-expanded", String(expanded));
        item.querySelector(".overview-card__more span").textContent = expanded ? "−" : "+";
      }
      renderDetails();
    });
  }

  async function refresh() {
    if (busy || document.hidden) return;
    busy = true;
    window.clearTimeout(timer);
    refreshButton.disabled = true;
    refreshButton.setAttribute("aria-busy", "true");
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch("/api/overview", {
        credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: controller.signal,
      });
      if (!response.ok) throw new Error("Status endpoint unavailable");
      const payload = await response.json();
      if (!payload.checkedAt || !Number.isFinite(Date.parse(payload.checkedAt)) || !payload.cards) {
        throw new Error("Invalid status reading");
      }
      for (const button of buttons) {
        const reading = payload.cards[button.dataset.overviewCard];
        if (!reading || !Object.hasOwn(labels, reading.state) || typeof reading.value !== "string"
            || typeof reading.description !== "string" || !Array.isArray(reading.rows)) {
          throw new Error("Incomplete status reading");
        }
      }
      snapshot = payload;
      stale = false;
      for (const button of buttons) {
        const reading = snapshot.cards[button.dataset.overviewCard];
        button.dataset.state = reading.state;
        button.querySelector("[data-overview-value]").textContent = reading.value;
        button.querySelector("[data-overview-description]").textContent = reading.description;
        button.querySelector("[data-overview-state]").textContent = labels[reading.state];
      }
      updated.textContent = `Checked ${formatDate(snapshot.checkedAt)} · Refreshes every 30 seconds`;
      overview.dataset.state = "ready";
    } catch {
      stale = true;
      overview.dataset.state = "unavailable";
      for (const button of buttons) {
        button.dataset.state = "unknown";
        button.querySelector("[data-overview-state]").textContent = snapshot ? "Stale" : "Unavailable";
        if (!snapshot) button.querySelector("[data-overview-value]").textContent = "Unavailable";
      }
      updated.textContent = snapshot
        ? `Update failed · Last checked ${formatDate(snapshot.checkedAt)} · Retrying in 30 seconds`
        : "Live status unavailable · Use Refresh status to retry";
    } finally {
      window.clearTimeout(timeout);
      busy = false;
      refreshButton.disabled = false;
      refreshButton.removeAttribute("aria-busy");
      renderDetails();
      if (!document.hidden) timer = window.setTimeout(refresh, 30000);
    }
  }

  refreshButton.addEventListener("click", refresh);
  document.addEventListener("visibilitychange", () => {
    window.clearTimeout(timer);
    if (!document.hidden) void refresh();
  });

  const workspaces = document.querySelector("[data-overview-workspaces]");
  if (workspaces) {
    const state = document.querySelector("[data-workspaces-status]");
    let workspaceScript = null, loaded = false;
    const target = () => ["terminals", "terminal-workspaces-title", "remote-access"].includes(location.hash.slice(1)) ? document.getElementById(location.hash.slice(1)) : null;
    const scroll = () => target()?.scrollIntoView({ block: "start" });
    const loadWorkspaces = () => {
      if (!workspaces.open || workspaceScript) return;
      state.textContent = "Loading operator workspaces…";
      const script = document.createElement("script");
      script.src = "/workspaces.js?v=20261213-overview-workspaces";
      script.addEventListener("load", () => { loaded = true; state.textContent = "Workspaces loaded. Closing this section keeps its sessions open."; scroll(); });
      script.addEventListener("error", () => { workspaceScript = null; script.remove(); state.textContent = "Workspaces could not load. Close and reopen this section to retry."; });
      workspaceScript = script; document.head.append(script);
    };
    workspaces.addEventListener("toggle", loadWorkspaces);
    const followSection = () => { if (!target()) return; workspaces.open = true; loadWorkspaces(); if (loaded) scroll(); };
    window.addEventListener("hashchange", followSection);
    for (const link of document.querySelectorAll('a[href="#terminals"], a[href="#remote-access"], a[href="#terminal-workspaces-title"]')) {
      link.addEventListener("click", () => { workspaces.open = true; loadWorkspaces(); if (loaded) requestAnimationFrame(() => document.getElementById(link.hash.slice(1))?.scrollIntoView({ block: "start" })); });
    }
    followSection();
  }
  void refresh();
})();
