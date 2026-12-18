import { fetchRelease } from "./packages/app-releases/index.mjs";
import { init, selectTab, setTheme } from "./signal/signal.js";
import { desktopUpdate, send, subscribe } from "./desktop.mjs";

const byId = id => document.getElementById(id);
const desktop = Boolean(window.__TAURI__);
document.querySelector(".sd-titlebar-telemetry").hidden = !desktop;
document.querySelector(".sd-window-controls").hidden = !desktop;
byId("check").hidden = !desktop;
init();
const form = byId("profile");
const action = byId("connect");
const disconnect = byId("disconnect");
const nocTab = byId("tab-noc");
const textFields = ["host", "group", "username", "login_origin"];
const switches = ["auto_reconnect", "auto_fill_saml", "prefer_ipv4"];
const timeout = "silent_saml_timeout_secs";
const phases = {
  disconnected: ["Disconnected", "pending"],
  authenticating: ["Signing in", "warning"],
  connecting: ["Connecting", "warning"],
  connected: ["Connected", "success"],
  reconnecting: ["Reconnecting", "warning"],
  paused: ["Disconnecting", "pending"],
  error: ["Error", "danger"],
};
let dirty = false;
let active = false;
let saving = false;
let snapshot;
let lastLog = "";
let lastRoutes = "";
const MAX_POINTS = 45;
const throughputHistory = [];
const latencyHistory = [];
let previousSample;
let update;
let checking = false;
let installing = false;

function message(id, text) {
  byId(id).textContent = text ?? "";
  byId(id).hidden = !text;
}

function duration(seconds) {
  if (seconds == null) return "—";
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(part => String(part).padStart(2, "0")).join(":");
}

function traffic(bytes) {
  if (bytes == null) return "—";
  const scale = Math.min(4, Math.floor(Math.log2(Math.max(bytes, 1)) / 10));
  return (bytes / 1024 ** scale).toFixed(scale ? 1 : 0) + " " + ["B", "KiB", "MiB", "GiB", "TiB"][scale];
}

function appendPoint(history, value) {
  history.push(value);
  if (history.length > MAX_POINTS) history.shift();
}

function plot(name, history) {
  const dot = byId(name + "-dot");
  dot.toggleAttribute("hidden", !history.length);
  const min = Math.min(...history);
  const max = Math.max(...history);
  const points = history.map((value, index) => {
    const x = history.length === 1 ? 240 : 240 * index / (history.length - 1);
    const y = max === min ? 48 : 65 - 34 * (value - min) / (max - min);
    return [x.toFixed(2), y.toFixed(2)];
  });
  if (points.length) {
    const [x, y] = points.at(-1);
    dot.setAttribute("cx", x);
    dot.setAttribute("cy", y);
  }
  const line = points.length > 1 ? points.join(" ") : "";
  byId(name + "-line").setAttribute("points", line);
  byId(name + "-area").setAttribute("points", line ? `0,68 ${line} 240,68` : "");
}

function metric(id, formatted) {
  const [number, unit] = formatted.split(" ");
  const suffix = document.createElement("small");
  suffix.textContent = " " + unit;
  byId(id).replaceChildren(number, suffix);
}

function renderTrends(stats) {
  const prev = previousSample;
  if (!stats && !prev) return;
  if (!stats || !prev || prev.connected_since_epoch_secs !== stats.connected_since_epoch_secs) {
    throughputHistory.length = 0;
    latencyHistory.length = 0;
    byId("throughput-value").textContent = "—";
    byId("throughput-split").textContent = "Waiting for traffic";
    byId("throughput-peak").textContent = "—";
    byId("latency-value").textContent = "—";
    byId("latency-split").textContent = "Waiting for probe";
    byId("latency-avg").textContent = "—";
  } else {
    if (stats.sampled_ms <= prev.sampled_ms) return;
    const seconds = (stats.sampled_ms - prev.sampled_ms) / 1000;
    const rxRate = Math.round((stats.bytes_received - prev.bytes_received) / seconds);
    const txRate = Math.round((stats.bytes_sent - prev.bytes_sent) / seconds);
    appendPoint(throughputHistory, rxRate + txRate);
    metric("throughput-value", traffic(rxRate + txRate) + "/s");
    byId("throughput-split").textContent = `↓ ${traffic(rxRate)}/s · ↑ ${traffic(txRate)}/s`;
    byId("throughput-peak").textContent = traffic(Math.max(...throughputHistory)) + "/s";
  }
  if (stats?.dpd_rtt_ms != null) {
    appendPoint(latencyHistory, stats.dpd_rtt_ms);
    metric("latency-value", stats.dpd_rtt_ms + " ms");
    const avg = latencyHistory.reduce((sum, value) => sum + value, 0) / latencyHistory.length;
    byId("latency-split").textContent = `min ${Math.min(...latencyHistory)} · max ${Math.max(...latencyHistory)} ms`;
    byId("latency-avg").textContent = Math.round(avg) + " ms";
  }
  previousSample = stats;
  plot("throughput", throughputHistory);
  plot("latency", latencyHistory);
}

function renderSession(stats) {
  const uptime = stats ? Math.max(0, Math.floor(Date.now() / 1000) - stats.connected_since_epoch_secs) : null;
  const remaining = stats?.session_timeout_secs == null ? null : Math.max(0, stats.session_timeout_secs - uptime);
  byId("uptime").textContent = duration(uptime);
  byId("remaining").textContent = duration(remaining);
  byId("client_ip").textContent = stats?.client_ipv4 ?? "—";
  byId("gateway_ip").textContent = stats?.server_ipv4 || "—";
  renderTrends(stats);
  byId("transfer").textContent = stats ? `↑ ${traffic(stats.bytes_sent)} ↓ ${traffic(stats.bytes_received)}` : "—";
  const routes = stats?.split_include ?? [];
  const key = routes.join(",");
  if (lastRoutes === key) return;
  lastRoutes = key;
  const toggle = byId("routes-toggle");
  toggle.textContent = routes.length + (routes.length === 1 ? " route" : " routes");
  toggle.disabled = !routes.length;
  toggle.setAttribute("aria-expanded", "false");
  byId("routes").hidden = true;
  byId("routes").replaceChildren(...routes.map(route => {
    const item = document.createElement("li");
    item.textContent = route;
    return item;
  }));
}

function renderLog(entries) {
  const key = JSON.stringify(entries);
  if (key === lastLog || !entries.length) return;
  lastLog = key;
  byId("activity").replaceChildren(...entries.map(entry => {
    const row = document.createElement("div");
    row.className = "sd-cluster";
    const stamp = document.createElement("time");
    stamp.className = "sd-status";
    stamp.dataset.tone = entry.tone;
    const date = new Date(entry.ts_epoch_secs * 1000);
    stamp.dateTime = date.toISOString();
    stamp.textContent = date.toLocaleTimeString([], { hour12: false });
    const content = document.createElement("code");
    content.textContent = entry.message;
    row.append(stamp, content);
    return row;
  }));
}

function render(state) {
  const wasConnected = snapshot?.phase.kind === "connected";
  snapshot = state;
  const { phase, config } = state;
  const [label, tone] = phases[phase.kind];
  const connected = phase.kind === "connected";
  const paused = phase.kind === "paused";
  active = !["disconnected", "error", "paused"].includes(phase.kind);
  byId("phase").textContent = phase.kind === "reconnecting" ? `Reconnecting in ${phase.next_retry_secs}s` : label;
  byId("badge").dataset.tone = tone;
  const gateway = config.host || "vpn.example.com";
  byId("gateway").textContent = gateway;
  byId("noc-gateway").textContent = gateway;
  byId("idle-bar").hidden = connected;
  byId("noc-meta").hidden = !connected;
  nocTab.hidden = !connected;
  nocTab.disabled = !connected;
  if (connected && !wasConnected) selectTab(nocTab);
  if (!connected && wasConnected && nocTab.ariaSelected === "true") selectTab(byId("tab-settings"));
  byId("auto_reconnect").checked = config.auto_reconnect;
  byId("elevation").hidden = state.is_elevated;
  action.textContent = active ? "Cancel" : "Connect";
  action.classList.toggle("sd-btn-primary", !active);
  disconnect.hidden = !connected && !paused;
  disconnect.textContent = paused ? "Disconnecting…" : "Disconnect";
  disconnect.disabled = paused || saving;
  message("notice", !state.wintun_ready ? "Wintun is unavailable." : phase.message || phase.reason || phase.stage ||
    (!config.host ? "Configure your VPN gateway in Settings first." : ""));
  message("banner", state.banner);
  renderSession(connected ? state.telemetry : null);
  renderLog(state.recent_events);
  if (!dirty) {
    for (const key of [...textFields, timeout]) byId(key).value = config[key];
    for (const key of switches) byId(key).checked = config[key];
  }
  action.disabled = saving || paused || (!active && (dirty || !config.host || !state.is_elevated || !state.wintun_ready));
  for (const field of form.elements) field.disabled = saving || active || paused;
  byId("saved").hidden = !state.has_saved_password;
  byId("password").placeholder = state.has_saved_password ? "Leave blank to keep" : "";
  byId("clear").disabled = saving || active || paused || dirty || !state.has_saved_password;
  syncUpdateButtons();
}

function syncUpdateButtons() {
  byId("check").disabled = checking || installing;
  byId("apply").disabled = checking || installing || !update;
}

async function command(kind, fields = {}) {
  try {
    await send({ kind, ...fields });
  } catch (error) {
    message("notice", String(error));
  }
}

async function profileCommand(kind, fields = {}) {
  if (saving) return;
  saving = true;
  if (snapshot) render(snapshot);
  try {
    const feedback = await send({ kind, ...fields });
    if (kind === "save_profile") {
      byId("password").value = "";
      dirty = false;
    }
    message("feedback", feedback);
  } catch (error) {
    message("feedback", String(error));
  } finally {
    saving = false;
    if (snapshot) render(snapshot);
  }
}

byId("theme").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "paper" ? "ink" : "paper"));
byId("routes-toggle").addEventListener("click", event => {
  const list = byId("routes");
  list.hidden = !list.hidden;
  event.currentTarget.setAttribute("aria-expanded", String(!list.hidden));
});
disconnect.addEventListener("click", () => command("disconnect"));
action.addEventListener("click", () => command(active ? "disconnect" : "connect"));
byId("relaunch").addEventListener("click", () => command("relaunch"));
byId("auto_reconnect").addEventListener("change", event => {
  if (desktop) command("set_auto_reconnect", { enabled: event.target.checked });
});
form.addEventListener("input", () => {
  dirty = true;
  action.disabled = !active;
  byId("clear").disabled = true;
  message("feedback", "Save your changes before connecting.");
});
form.addEventListener("submit", event => {
  event.preventDefault();
  if (!desktop) return message("feedback", "Open Weave for Windows to save a profile.");
  const config = Object.fromEntries(textFields.map(key => [key, byId(key).value.trim()]));
  for (const key of switches) config[key] = byId(key).checked;
  config[timeout] = Number(byId(timeout).value);
  const password = byId("password").value || null;
  profileCommand("save_profile", { config, password });
});
for (const [id, kind] of [["clear", "clear_password"], ["clear-cookies", "clear_saml_cookies"]]) {
  byId(id).addEventListener("click", () => profileCommand(kind));
}

byId("check").addEventListener("click", async () => {
  if (checking || installing) return;
  checking = true;
  syncUpdateButtons();
  try {
    byId("offer").hidden = true;
    message("status", "Checking for updates…");
    update = await desktopUpdate();
    byId("offer").hidden = !update;
    if (update) byId("available").textContent = update.version + " available";
    message("status", update ? "" : "Up to date.");
  } catch (error) {
    update = null;
    message("status", String(error));
  } finally {
    checking = false;
    syncUpdateButtons();
  }
});
byId("apply").addEventListener("click", async () => {
  if (!update || checking || installing) return;
  installing = true;
  syncUpdateButtons();
  message("status", "Downloading and installing update…");
  try {
    await update.apply();
  } catch (error) {
    installing = false;
    update = null;
    byId("offer").hidden = true;
    message("status", String(error));
    syncUpdateButtons();
  }
});

if (desktop) {
  subscribe(render).then(() => command("snapshot")).catch(error => message("notice", String(error)));
} else {
  byId("auto_reconnect").disabled = true;
}

fetchRelease("weave").then(release => {
  byId("version").textContent = release.version;
  byId("release-notes").textContent = release.notes.join(" ");
}).catch(error => message("status", String(error)));
