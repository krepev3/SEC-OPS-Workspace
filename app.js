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

const applications = Object.freeze({
  wazuh: Object.freeze({
    name: "Wazuh",
    url: "https://172.16.5.5/app/login",
  }),
  patchmon: Object.freeze({
    name: "PatchMon",
    url: "http://172.16.5.5:3000/login",
  }),
  "rbac-map": Object.freeze({
    name: "RBAC Map",
    url: "https://rbacmap.com/roles/entra-global-admin/",
  }),
  "bloodhound-ce": Object.freeze({
    name: "BloodHound CE",
    url: "http://172.16.30.144:8080/ui/explore",
  }),
  patchlens: Object.freeze({
    name: "PatchLens.io",
    url: "https://www.patchlens.io/?start_date=2026-11-01&end_date=2026-11-30&page=1",
  }),
  "spiderfoot-cti": Object.freeze({
    name: "SpiderFoot CTI",
    url: "http://172.16.30.144:8084/newscan",
  }),
  nvd: Object.freeze({
    name: "National Vulnerability Database",
    url: "https://nvd.nist.gov/vuln/detail/cve-2026-118146",
  }),
  msrc: Object.freeze({
    name: "MSRC",
    url: "https://msrc.microsoft.com/update-guide/vulnerability/",
  }),
  "trendmicro-crem": Object.freeze({
    name: "TrendMicro CREM",
    url: "https://signin.v1.trendmicro.com/?RelayState=%2Findex.html%23%2Fdashboard&reauth=true",
  }),
  "fortigate-401f": Object.freeze({
    name: "SUTS FortiGate 401F",
    url: "https://172.16.254.35:8843",
  }),
  manageengine: Object.freeze({
    name: "ManageEngine",
    url: "https://172.16.5.51:8383/client#/uems/agent",
  }),
  entra: Object.freeze({
    name: "Entra",
    url: "https://intune.microsoft.com/#home",
  }),
  "entra-id": Object.freeze({
    name: "Entra ID",
    url: "https://entra.microsoft.com/#home",
  }),
  "suts-inventory": Object.freeze({
    name: "SUTS Inventory",
    url: "https://swinburnesarawak.sharepoint.com/:x:/r/sites/informationtechnologyservices/_layouts/15/Doc.aspx?sourcedoc=%7B3707D9F2-D727-45CB-B547-8B86CDEBE334%7D&file=SUTS-SECVISIBILITY-3.11.26.xlsx&action=default&mobileredirect=true",
  }),
  "web-application-security": Object.freeze({
    name: "Web Application Security",
    url: "https://swinburnesarawak.sharepoint.com/sites/informationtechnologyservices/Shared%20Documents/Forms/AllItems.aspx?csf=1&web=1&e=N3QsEy&ovuser=3f639a9b%2D27c8%2D4403%2D82b1%2Debfb88052d15%2Caothman%40swinburne%2Eedu%2Emy&TeamsCID=e0999f0e%2D673b%2D4bc8%2D9166%2D45aae944c9b3&OR=Teams%2DHL&CT=1794796568745&clickparams=eyJBcHBOYW1lIjoiVGVhbXMtRGVza3RvcCIsIkFwcFZlcnNpb24iOiI0OS8yNjEwMTUxNTIyMCJ9&CID=31464fa2%2D00a6%2D8000%2Deddb%2Dd98e51040c55&cidOR=SPO&FolderCTID=0x012000AD30AAC72ABBAE4BAD23F34F05F6A6F9&id=%2Fsites%2Finformationtechnologyservices%2FShared%20Documents%2FCybersecurity%2FMonthly%20Report%2FNIST%20CSF2%2E0%20FW%2F2%2DID%20%2D%20Identify%2FAM%2DAsset%20Mgmt%2FWeb%20Application",
  }),
  "vlan-allocation": Object.freeze({
    name: "VLAN Allocation",
    url: "https://swinburnesarawak.sharepoint.com/sites/itwiki/Pages/VLAN%20Allocation.aspx",
  }),
  "services-desk": Object.freeze({
    name: "Services Desk",
    url: "https://servicedesk.swinburne.edu.my/app/itservicedesk/ui/requests",
  }),
  "threat-map-greynoise": Object.freeze({
    name: "Threat Map GreyNoise",
    url: "https://threat-map.greynoise.io/",
  }),
  "ransomware-live": Object.freeze({
    name: "Ransomware.live",
    url: "https://www.ransomware.live/",
  }),
  "darkweb-resource": Object.freeze({
    name: "DarkWeb Resource",
    url: "https://deepdarkcti-field-index.arclyxt.chatgpt.site/docs/ransomware_gang/",
  }),
  "mitre-attack": Object.freeze({
    name: "MITRE ATT&CK",
    url: "https://attack.mitre.org/",
  }),
  "mitre-d3fend": Object.freeze({
    name: "MITRE D3FEND",
    url: "https://d3fend.mitre.org/",
  }),
  "suts-snyk": Object.freeze({
    name: "SUTS Snyk",
    url: "https://app.snyk.io/login?redirectUri=L29yZy9hcHBzZGV2c3dpbmJ1cm5lL3Byb2plY3QvNjZlOTY1YWItZGQ3OS00Yjc2LTgxMmQtYjg5MTYyZDQ4NzI1P2Zyb21HaXRIdWJBdXRoPXRydWU&from=snyk_auth_link",
  }),
  "ciso-assistant": Object.freeze({
    name: "CISO Assistant",
    url: "https://172.16.5.244:8443/analytics",
  }),
  "nist-csf-maturity": Object.freeze({
    name: "NIST CSF 2.0 Maturity Tool",
    url: "https://swinburnesarawak.sharepoint.com/:x:/r/sites/informationtechnologyservices/Shared%20Documents/Cybersecurity/Monthly%20Report/My%20Report/TNE%20Sarawak%20-%20Governance%20Risk%20and%20Compliance%20-%20Australia/2026/NIST-CSF2.0-Maturity-Tool-v1.0%20-%20Sarawak.xlsx?d=we54a43d8765242d1a7bba66f75dcd988&csf=1&web=1&e=8zGDfP",
  }),
  "google-drive": Object.freeze({
    name: "Google Drive",
    url: "https://drive.google.com/drive/my-drive",
  }),
  "proton-drive": Object.freeze({
    name: "Proton Drive",
    url: "https://drive.proton.me/u/1/YMOQzG4mxPRQiXgNNjuO-ZR99EvD6fSMu8hXFaxlCXxzNxzUEgrn3ucvw4cLsPLEH3I1F5Bp-krPsVK4-OvhLg==/folder/MOabi7Cgpljh5dRRydojx77WipneF_JTxX6IwB9rcP8wqg3KcTba3sq4a5prFJdWu-lOChDrn6lE7d6oi5SQ0Q==",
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
  button.setAttribute("aria-label", `Arm the ${config.teamName} disconnect killswitch`);

  const label = button.querySelector("[data-shell-killswitch-label]");

  if (label) {
    label.textContent = "Killswitch";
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
      label.textContent = "Confirm";
    }

    setLauncherStatus(`${config.teamName} KILLSWITCH armed. Click CONFIRM within 5 seconds to disconnect all sessions.`);
    window.clearTimeout(shellKillswitchArmTimers.get(team));
    shellKillswitchArmTimers.set(team, window.setTimeout(() => {
      resetShellKillswitch(team, button);
      setLauncherStatus(`${config.teamName} KILLSWITCH disarmed. No sessions were disconnected.`);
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

  const destination = new URL(candidate);

  if (!["http:", "https:"].includes(destination.protocol)) {
    throw new Error("The Guacamole gateway must use HTTP or HTTPS.");
  }

  if (destination.username || destination.password) {
    throw new Error("Remove credentials from the URL and sign in inside Guacamole.");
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
  const status = document.getElementById("launcher-status");

  if (!status) {
    return;
  }

  const messageNode = status.querySelector(".launcher-status__message");

  if (messageNode) {
    messageNode.textContent = message;
  } else {
    status.textContent = message;
  }

  status.dataset.state = isError ? "error" : "ready";
}

function updateSystemClock() {
  const clock = document.getElementById("system-clock");

  if (!clock) {
    return;
  }

  const now = new Date();
  const formattedTime = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kuching",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(now);

  clock.textContent = formattedTime;
  clock.dateTime = now.toISOString();
}

function launchApplication(applicationId) {
  const application = applications[applicationId];

  if (!application) {
    setLauncherStatus("Application not found.", true);
    return;
  }

  let destination;

  try {
    destination = new URL(application.url);
  } catch {
    setLauncherStatus(`Invalid URL configured for ${application.name}.`, true);
    return;
  }

  if (!["http:", "https:"].includes(destination.protocol)) {
    setLauncherStatus(`Blocked unsupported URL for ${application.name}.`, true);
    return;
  }

  setLauncherStatus(`Opening ${application.name} in a new tab...`);
  window.open(destination.href, "_blank", "noopener,noreferrer");
}

async function createAndDownloadPortalBackup(button) {
  const label = button.querySelector("[data-backup-label]");
  const defaultLabel = "Create & download ZIP";

  if (button.disabled) {
    return;
  }

  button.disabled = true;
  button.dataset.state = "busy";

  if (label) {
    label.textContent = "Creating fresh ZIP...";
  }

  setLauncherStatus("Creating a fresh SEC//OPS project backup...");

  try {
    const response = await fetch("/api/portal-backup/create", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-SECOPS-Action": "portal-backup-create",
      },
      body: JSON.stringify({ action: "create" }),
    });
    const payload = await response.json().catch(() => ({}));

    if (!response.ok || !payload.downloadUrl || !payload.filename) {
      throw new Error(payload.message || `Backup request failed with HTTP ${response.status}.`);
    }

    const download = document.createElement("a");
    download.href = payload.downloadUrl;
    download.download = payload.filename;
    download.hidden = true;
    document.body.append(download);
    download.click();
    download.remove();
    button.dataset.state = "complete";

    if (label) {
      label.textContent = "Fresh ZIP downloaded";
    }

    setLauncherStatus(`${payload.filename} created and downloaded.`);
  } catch (error) {
    button.dataset.state = "error";

    if (label) {
      label.textContent = "Backup failed";
    }

    setLauncherStatus(error instanceof Error ? error.message : "Unable to create the portal backup.", true);
  } finally {
    button.disabled = false;
    window.setTimeout(() => {
      button.dataset.state = "idle";

      if (label) {
        label.textContent = defaultLabel;
      }
    }, 3500);
  }
}

document.addEventListener("click", (event) => {
  const backupButton = event.target.closest("[data-backup-download]");
  const killswitchButton = event.target.closest("[data-shell-killswitch]");
  const shellAddButton = event.target.closest("[data-shell-add]");
  const shellCloseButton = event.target.closest("[data-shell-close]");
  const shellTab = event.target.closest("[data-shell-tab]");

  if (backupButton) {
    void createAndDownloadPortalBackup(backupButton);
    return;
  }

  if (killswitchButton) {
    void handleShellKillswitch(killswitchButton.dataset.shellKillswitch, killswitchButton);
    return;
  }

  if (shellAddButton) {
    createShellSession(shellAddButton.dataset.shellAdd);
    return;
  }

  if (shellCloseButton) {
    closeShellSession(shellCloseButton.dataset.shellClose, Number(shellCloseButton.dataset.shellId));
    return;
  }

  if (shellTab) {
    activateShellSession(shellTab.dataset.shellTab, Number(shellTab.dataset.shellId));
    return;
  }

  const launchButton = event.target.closest("[data-app-id]");

  if (!launchButton) {
    return;
  }

  launchApplication(launchButton.dataset.appId);
});

window.launchApplication = launchApplication;

initializeShellWorkspaces();
initializeRemoteDesktop();
document.querySelector("[data-wsl-ip]").textContent = shellRuntime.wslIp;
document.querySelector("[data-destination-count]").textContent = String(
  document.querySelectorAll("[data-app-id], [data-footer-destination]").length,
);
updateSystemClock();
window.setInterval(updateSystemClock, 1000);
