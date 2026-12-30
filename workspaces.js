"use strict";

const shellHost = window.location.hostname || "127.0.0.1";
const shellRuntime = Object.freeze({
  bluePort: Number(window.SECOPS_RUNTIME?.bluePort) || 7681,
  redPort: Number(window.SECOPS_RUNTIME?.redPort) || 7682,
  wslIp: String(window.SECOPS_RUNTIME?.wslIp || shellHost),
});
const remoteDesktopRuntime = Object.freeze({
  guacamoleUrl: String(window.SECOPS_RUNTIME?.guacamoleUrl || "").trim(),
  targetLabel: String(window.SECOPS_RUNTIME?.remoteTargetLabel || "").trim(),
});
const REMOTE_DESKTOP_STORAGE_KEY = "secops.remote-desktop.v2";
const DEFAULT_RDP_TARGET_LABEL = "Choose in Guacamole";
const shellProtocol = window.location.protocol === "https:" ? "https:" : "http:";

function buildShellEndpoint(configuredEndpoint, port) {
  if (configuredEndpoint) {
    return new URL(configuredEndpoint, window.location.href).toString();
  }

  return `${shellProtocol}//${shellHost}:${port}/`;
}

const SHELL_WORKSPACE_CONFIG = Object.freeze({
  blue: Object.freeze({
    endpoint: buildShellEndpoint(window.SECOPS_RUNTIME?.blueEndpoint, shellRuntime.bluePort),
    label: "BLUE",
    maxSessions: 4,
    title: "Blue Team idle web CLI terminal session",
  }),
  red: Object.freeze({
    endpoint: buildShellEndpoint(window.SECOPS_RUNTIME?.redEndpoint, shellRuntime.redPort),
    label: "RED",
    maxSessions: 4,
    title: "Red Team idle web CLI terminal session",
  }),
});

const SHELL_KILLSWITCH_CONFIG = Object.freeze({
  blue: Object.freeze({
    actionHeader: "blue-shell-disconnect",
    endpoint: "/api/blue-shell/disconnect",
    sessionLabel: "terminal session",
    teamName: "Blue Team",
  }),
  red: Object.freeze({
    actionHeader: "red-shell-disconnect",
    endpoint: "/api/red-shell/disconnect",
    sessionLabel: "terminal session",
    teamName: "Red Team",
  }),
});

const shellWorkspaceManagers = new Map();
const shellKillswitchArmTimers = new Map();
const shellKillswitchBusyTeams = new Set();

function resetShellKillswitch(team, button) {
  const config = SHELL_KILLSWITCH_CONFIG[team];

  window.clearTimeout(shellKillswitchArmTimers.get(team));
  shellKillswitchArmTimers.delete(team);
  button.dataset.armed = "false";
  button.dataset.state = "idle";
  button.disabled = false;
  button.setAttribute("aria-label", `Disconnect all ${config.teamName} terminal sessions`);

  const label = button.querySelector("[data-shell-killswitch-label]");

  if (label) {
    label.textContent = "Disconnect all";
  }
}

async function handleShellKillswitch(team, button) {
  const config = SHELL_KILLSWITCH_CONFIG[team];
  const label = button.querySelector("[data-shell-killswitch-label]");

  if (!config || shellKillswitchBusyTeams.has(team)) {
    return;
  }

  if (button.dataset.armed !== "true") {
    button.dataset.armed = "true";
    button.dataset.state = "armed";
    button.setAttribute("aria-label", `Confirm disconnecting all active ${config.teamName} sessions`);

    if (label) {
      label.textContent = "Confirm disconnect";
    }

    setLauncherStatus(`Click Confirm disconnect within 5 seconds to close all ${config.teamName} sessions.`);
    window.clearTimeout(shellKillswitchArmTimers.get(team));
    shellKillswitchArmTimers.set(team, window.setTimeout(() => {
      resetShellKillswitch(team, button);
      setLauncherStatus(`Disconnect cancelled. ${config.teamName} sessions remain open.`);
    }, 5000));
    return;
  }

  window.clearTimeout(shellKillswitchArmTimers.get(team));
  shellKillswitchArmTimers.delete(team);
  shellKillswitchBusyTeams.add(team);
  button.dataset.armed = "false";
  button.dataset.state = "busy";
  button.disabled = true;

  if (label) {
    label.textContent = "Disconnecting";
  }

  setLauncherStatus(`Disconnecting all active ${config.teamName} sessions...`);

  try {
    const response = await fetch(config.endpoint, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-SECOPS-Action": config.actionHeader,
      },
      body: JSON.stringify({ action: "disconnect" }),
    });
    const payload = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(payload.message || `Disconnect request failed with HTTP ${response.status}.`);
    }

    button.dataset.state = "complete";

    if (label) {
      label.textContent = "Disconnected";
    }

    if (payload.disconnected > 0) {
      setLauncherStatus(`${payload.disconnected} ${config.teamName} ${config.sessionLabel}${payload.disconnected === 1 ? "" : "s"} disconnected. Workspace recycled; use + to open a fresh session.`);
    } else {
      setLauncherStatus(`${config.teamName} workspace recycled. No active sessions were found.`);
    }

    clearShellWorkspaceSessions(team);
  } catch (error) {
    button.dataset.state = "error";

    if (label) {
      label.textContent = "Failed";
    }

    setLauncherStatus(error instanceof Error ? error.message : `Unable to disconnect ${config.teamName} sessions.`, true);
  } finally {
    shellKillswitchBusyTeams.delete(team);
    button.disabled = false;
    window.setTimeout(() => resetShellKillswitch(team, button), 3000);
  }
}

function updateShellWorkspaceChrome(manager) {
  const sessionCount = manager.sessions.size;
  manager.count.textContent = `${String(sessionCount).padStart(2, "0")} / ${String(manager.config.maxSessions).padStart(2, "0")}`;
  manager.addButton.disabled = sessionCount >= manager.config.maxSessions;

  manager.sessions.forEach(({ closeButton }) => {
    closeButton.disabled = sessionCount === 1;
  });
}

function activateShellSession(team, sessionId) {
  const manager = shellWorkspaceManagers.get(team);

  if (!manager || !manager.sessions.has(sessionId)) {
    return;
  }

  manager.activeId = sessionId;
  manager.sessions.forEach(({ frame, tab }, id) => {
    const isActive = id === sessionId;
    tab.classList.toggle("is-active", isActive);
    tab.setAttribute("aria-selected", String(isActive));
    tab.tabIndex = isActive ? 0 : -1;
    frame.classList.toggle("is-active", isActive);
    frame.hidden = !isActive;
  });

  manager.sessions.get(sessionId).tab.focus({ preventScroll: true });
}

function createShellSession(team) {
  const manager = shellWorkspaceManagers.get(team);

  if (!manager || manager.sessions.size >= manager.config.maxSessions) {
    setLauncherStatus(`Maximum ${team} terminal sessions reached.`, true);
    return;
  }

  manager.sequence += 1;
  const sessionId = manager.sequence;
  const displayNumber = String(sessionId).padStart(2, "0");

  const tabItem = document.createElement("div");
  tabItem.className = "shell-workspace__tab-item";
  tabItem.dataset.shellTabItem = `${team}-${sessionId}`;

  const tab = document.createElement("button");
  tab.className = "shell-workspace__tab";
  tab.id = `shell-tab-${team}-${sessionId}`;
  tab.type = "button";
  tab.role = "tab";
  tab.setAttribute("aria-selected", "false");
  tab.setAttribute("aria-controls", `${team}-team-terminal-${sessionId}`);
  tab.dataset.shellTab = team;
  tab.dataset.shellId = String(sessionId);
  tab.tabIndex = -1;

  const tabPrefix = document.createElement("span");
  tabPrefix.textContent = manager.config.label;
  tab.append(tabPrefix, ` ${displayNumber}`);

  const closeButton = document.createElement("button");
  closeButton.className = "shell-workspace__tab-close";
  closeButton.type = "button";
  closeButton.setAttribute("aria-label", `Close ${team} terminal ${sessionId}`);
  closeButton.title = "Close terminal";
  closeButton.dataset.shellClose = team;
  closeButton.dataset.shellId = String(sessionId);
  closeButton.textContent = "×";

  tabItem.append(tab, closeButton);
  manager.tabList.append(tabItem);

  const frame = document.createElement("iframe");
  frame.className = "shell-workspace__frame";
  frame.id = `${team}-team-terminal-${sessionId}`;
  frame.src = manager.config.endpoint;
  frame.title = `${manager.config.title} ${sessionId}`;
  frame.role = "tabpanel";
  frame.setAttribute("aria-labelledby", tab.id);
  frame.dataset.shellFrame = team;
  frame.dataset.shellId = String(sessionId);
  frame.loading = "eager";
  frame.allow = "clipboard-read; clipboard-write";
  frame.hidden = true;
  manager.sessionContainer.append(frame);

  manager.sessions.set(sessionId, { closeButton, frame, tab, tabItem });
  updateShellWorkspaceChrome(manager);
  activateShellSession(team, sessionId);
  setLauncherStatus(`${manager.config.label} terminal ${displayNumber} opened.`);
}

function closeShellSession(team, sessionId) {
  const manager = shellWorkspaceManagers.get(team);

  if (!manager || manager.sessions.size === 1 || !manager.sessions.has(sessionId)) {
    return;
  }

  const sessionIds = Array.from(manager.sessions.keys());
  const closedIndex = sessionIds.indexOf(sessionId);
  const wasActive = manager.activeId === sessionId;
  const { frame, tabItem } = manager.sessions.get(sessionId);

  frame.src = "about:blank";
  frame.remove();
  tabItem.remove();
  manager.sessions.delete(sessionId);

  if (wasActive) {
    const remainingIds = Array.from(manager.sessions.keys());
    activateShellSession(team, remainingIds[Math.min(closedIndex, remainingIds.length - 1)]);
  }

  updateShellWorkspaceChrome(manager);
  setLauncherStatus(`${manager.config.label} terminal ${String(sessionId).padStart(2, "0")} closed.`);
}

function clearShellWorkspaceSessions(team) {
  const manager = shellWorkspaceManagers.get(team);

  if (!manager) {
    return;
  }

  manager.sessions.forEach(({ frame, tabItem }) => {
    frame.src = "about:blank";
    frame.remove();
    tabItem.remove();
  });

  manager.sessions.clear();
  manager.activeId = null;
  manager.sequence = 0;
  updateShellWorkspaceChrome(manager);
}

function initializeShellWorkspaces() {
  Object.entries(SHELL_WORKSPACE_CONFIG).forEach(([team, config]) => {
    const workspace = document.querySelector(`[data-shell-workspace="${team}"]`);

    if (!workspace) {
      return;
    }

    const tab = workspace.querySelector(`[data-shell-tab="${team}"][data-shell-id="1"]`);
    const closeButton = workspace.querySelector(`[data-shell-close="${team}"][data-shell-id="1"]`);
    const frame = workspace.querySelector(`[data-shell-frame="${team}"][data-shell-id="1"]`);
    const tabItem = workspace.querySelector(`[data-shell-tab-item="${team}-1"]`);
    const manager = {
      activeId: 1,
      addButton: workspace.querySelector(`[data-shell-add="${team}"]`),
      config,
      count: workspace.querySelector(`[data-shell-count="${team}"]`),
      sequence: 1,
      sessionContainer: workspace.querySelector(`[data-shell-sessions="${team}"]`),
      sessions: new Map(),
      tabList: workspace.querySelector(`[data-shell-tab-list="${team}"]`),
    };

    if (!tab || !closeButton || !frame || !tabItem || !manager.addButton || !manager.count || !manager.sessionContainer || !manager.tabList) {
      return;
    }

    frame.src = config.endpoint;

    manager.sessions.set(1, { closeButton, frame, tab, tabItem });
    shellWorkspaceManagers.set(team, manager);
    updateShellWorkspaceChrome(manager);
  });
}

function getSavedRemoteDesktopConfig() {
  try {
    const storedValue = window.localStorage.getItem(REMOTE_DESKTOP_STORAGE_KEY);

    if (!storedValue) {
      return {};
    }

    const storedConfig = JSON.parse(storedValue);
    return storedConfig && typeof storedConfig === "object" ? storedConfig : {};
  } catch {
    return {};
  }
}

function saveRemoteDesktopConfig(guacamoleUrl, targetLabel) {
  try {
    window.localStorage.setItem(REMOTE_DESKTOP_STORAGE_KEY, JSON.stringify({
      guacamoleUrl,
      targetLabel,
    }));
  } catch {
    // The workspace still works when browser storage is unavailable.
  }
}

function parseGuacamoleUrl(value) {
  const candidate = String(value || "").trim();

  if (!candidate) {
    throw new Error("Enter the Guacamole gateway URL first.");
  }

  const destination = new URL(candidate, candidate.startsWith("/") ? window.location.origin : undefined);

  if (!["http:", "https:"].includes(destination.protocol)) {
    throw new Error("The Guacamole gateway must use HTTP or HTTPS.");
  }

  if (destination.username || destination.password) {
    throw new Error("Remove credentials from the URL and sign in inside Guacamole.");
  }

  if (window.location.protocol === "https:" && destination.protocol !== "https:") {
    throw new Error("Use an HTTPS gateway when connecting from this HTTPS portal.");
  }

  return destination.href;
}

function initializeRemoteDesktop() {
  const workspace = document.querySelector("[data-rdp-workspace]");

  if (!workspace) {
    return;
  }

  const form = workspace.querySelector("[data-rdp-config]");
  const frame = workspace.querySelector("[data-rdp-frame]");
  const emptyState = workspace.querySelector("[data-rdp-empty]");
  const gatewayInput = workspace.querySelector("[data-guacamole-url]");
  const targetInput = workspace.querySelector("[data-remote-target-input]");
  const targetLabels = workspace.querySelectorAll("[data-remote-target]");
  const status = workspace.querySelector("[data-rdp-status]");
  const statusLabel = status?.querySelector("span");
  const feedback = workspace.querySelector("[data-rdp-feedback]");
  const clearButton = workspace.querySelector("[data-rdp-clear]");
  const popoutButton = workspace.querySelector("[data-rdp-popout]");

  if (!form || !frame || !emptyState || !gatewayInput || !targetInput || !status || !statusLabel || !feedback || !clearButton || !popoutButton) {
    return;
  }

  const savedConfig = getSavedRemoteDesktopConfig();
  let activeGatewayUrl = "";

  function setStatus(state, label) {
    status.dataset.state = state;
    statusLabel.textContent = label;
  }

  function setTargetLabel(value) {
    const target = String(value || "").trim() || DEFAULT_RDP_TARGET_LABEL;
    targetLabels.forEach((label) => {
      label.textContent = target;
    });
    return target;
  }

  function loadWorkspace(rawUrl, targetValue, shouldSave = true) {
    let gatewayUrl;

    try {
      gatewayUrl = parseGuacamoleUrl(rawUrl);
    } catch (error) {
      setStatus("error", "Configuration error");
      feedback.textContent = error instanceof Error ? error.message : "Invalid Guacamole gateway URL.";
      setLauncherStatus(feedback.textContent, true);
      gatewayInput.focus();
      return false;
    }

    const target = setTargetLabel(targetValue);
    activeGatewayUrl = gatewayUrl;
    gatewayInput.value = gatewayUrl;
    targetInput.value = target === DEFAULT_RDP_TARGET_LABEL ? "" : target;
    frame.hidden = false;
    emptyState.hidden = true;
    popoutButton.disabled = false;
    setStatus("loading", "Loading gateway");
    feedback.textContent = "Loading the Guacamole web client inside the workspace.";
    frame.src = gatewayUrl;

    if (shouldSave) {
      saveRemoteDesktopConfig(gatewayUrl, target === DEFAULT_RDP_TARGET_LABEL ? "" : target);
    }

    setLauncherStatus("Loading the Guacamole remote-access workspace...");
    return true;
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    loadWorkspace(gatewayInput.value, targetInput.value);
  });

  frame.addEventListener("load", () => {
    if (!activeGatewayUrl) {
      return;
    }

    setStatus("ready", "Gateway loaded");
    feedback.textContent = "Guacamole loaded. Sign in there and choose a configured remote connection.";
    setLauncherStatus("Guacamole remote-access workspace loaded.");
  });

  clearButton.addEventListener("click", () => {
    activeGatewayUrl = "";
    frame.src = "about:blank";
    frame.hidden = true;
    emptyState.hidden = false;
    gatewayInput.value = "";
    targetInput.value = "";
    popoutButton.disabled = true;
    setTargetLabel(remoteDesktopRuntime.targetLabel);
    setStatus("unconfigured", "Awaiting gateway");
    feedback.textContent = "Configuration cleared from this browser. No credentials were stored.";

    try {
      window.localStorage.removeItem(REMOTE_DESKTOP_STORAGE_KEY);
    } catch {
      // Ignore unavailable browser storage.
    }

    setLauncherStatus("Guacamole remote-access workspace reset.");
  });

  popoutButton.addEventListener("click", () => {
    if (!activeGatewayUrl) {
      return;
    }

    window.open(activeGatewayUrl, "_blank", "noopener,noreferrer");
  });

  const initialTarget = String(savedConfig.targetLabel || remoteDesktopRuntime.targetLabel || DEFAULT_RDP_TARGET_LABEL);
  const initialGatewayUrl = String(savedConfig.guacamoleUrl || remoteDesktopRuntime.guacamoleUrl || "");
  setTargetLabel(initialTarget);
  targetInput.value = initialTarget === DEFAULT_RDP_TARGET_LABEL ? "" : initialTarget;

  if (initialGatewayUrl) {
    loadWorkspace(initialGatewayUrl, initialTarget, false);
  }
}

function setLauncherStatus(message, isError = false) {
  window.SECOPS?.setStatus(message, isError);
}

document.addEventListener("click", (event) => {
  const killswitch = event.target.closest("[data-shell-killswitch]");
  const add = event.target.closest("[data-shell-add]");
  const close = event.target.closest("[data-shell-close]");
  const tab = event.target.closest("[data-shell-tab]");
  if (killswitch) void handleShellKillswitch(killswitch.dataset.shellKillswitch, killswitch);
  else if (add) createShellSession(add.dataset.shellAdd);
  else if (close) closeShellSession(close.dataset.shellClose, Number(close.dataset.shellId));
  else if (tab) activateShellSession(tab.dataset.shellTab, Number(tab.dataset.shellId));
});

initializeShellWorkspaces();
initializeRemoteDesktop();
