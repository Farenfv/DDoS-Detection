/* Dashboard behaviour: Socket.IO state updates, chart, tables, actions. */
/* global Chart, io */

"use strict";

const state = {
  overview: null,
  history: [],
  alerts: [],
  chart: null,
};

const $ = (id) => document.getElementById(id);

// ---- theme management -----------------------------------------------------

function initTheme() {
  const saved = localStorage.getItem("ddos-theme");
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const theme = saved || (prefersDark ? "dark" : "light");
  setTheme(theme);
}

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("ddos-theme", theme);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme");
  setTheme(current === "light" ? "dark" : "light");
}

// ---- formatting helpers ---------------------------------------------------

function fmtNumber(value) {
  return Number(value || 0).toLocaleString();
}

function fmtBytes(bytes) {
  let size = Number(bytes || 0);
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${index ? size.toFixed(1) : size} ${units[index]}`;
}

function fmtTime(seconds) {
  const date = new Date(seconds * 1000);
  return date.toLocaleTimeString();
}

// ---- toast notifications --------------------------------------------------

function toast(title, body, kind) {
  const holder = $("toasts");
  if (!holder) return;
  const item = document.createElement("div");
  item.className = `toast ${kind || ""}`;
  item.innerHTML = `<div class="title"></div><div class="body"></div>`;
  item.querySelector(".title").textContent = title;
  item.querySelector(".body").textContent = body || "";
  holder.appendChild(item);
  setTimeout(() => item.remove(), 6000);
}

// ---- chart ----------------------------------------------------------------

function initChart() {
  const canvas = $("traffic-chart");
  if (!canvas || typeof Chart === "undefined") return;
  const grid = "rgba(148, 163, 184, 0.12)";
  state.chart = new Chart(canvas, {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label: "Unsolicited events/s",
          data: [],
          borderColor: "#f87171",
          backgroundColor: "rgba(248, 113, 113, 0.15)",
          fill: true,
          tension: 0.3,
          borderWidth: 2,
          pointRadius: 0,
        },
        {
          label: "All events/s",
          data: [],
          borderColor: "#60a5fa",
          borderDash: [4, 4],
          tension: 0.3,
          borderWidth: 1.5,
          pointRadius: 0,
          fill: false,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 200 },
      interaction: { mode: "index", intersect: false },
      scales: {
        x: { ticks: { color: "#8fa1bb", maxTicksLimit: 8 }, grid: { color: grid } },
        y: { beginAtZero: true, ticks: { color: "#8fa1bb", precision: 0 }, grid: { color: grid } },
      },
      plugins: { legend: { labels: { color: "#cbd5e1", boxWidth: 16 } } },
    },
  });
}

function renderChart() {
  if (!state.chart) return;
  const history = state.history;
  state.chart.data.labels = history.map((point) => fmtTime(point.time / 1000));
  state.chart.data.datasets[0].data = history.map((point) => point.unsolicited);
  state.chart.data.datasets[1].data = history.map((point) => point.events);
  state.chart.update("none");
}

// ---- overview cards -------------------------------------------------------

function renderOverview() {
  const overview = state.overview;
  if (!overview) return;

  const setText = (id, text) => {
    const element = $(id);
    if (element) element.textContent = text;
  };

  setText("stat-total-events", fmtNumber(overview.total_events));
  setText("stat-total-bytes", fmtBytes(overview.total_bytes));
  setText("stat-rate", overview.global ? `${overview.global.rate.toFixed(1)}/s` : "0/s");
  setText("stat-unsolicited", overview.global ? `${overview.global.unsolicited_rate.toFixed(1)}/s` : "0/s");
  setText("stat-sources", fmtNumber(overview.active_sources));
  setText("stat-detections", fmtNumber(overview.alerts_count));

  const blocked = $("stat-blocked");
  if (blocked) {
    blocked.textContent = fmtNumber(overview.blocked_count);
    blocked.classList.toggle("danger", overview.blocked_count > 0);
  }

  const badge = $("mode-badge");
  if (badge) {
    badge.textContent = overview.mode;
    badge.classList.toggle("replay", overview.mode === "demo" || overview.mode === "pcap");
    badge.classList.toggle("live", overview.mode === "capture" || overview.mode === "connections");
  }

  const note = $("monitor-note");
  if (note) {
    if (overview.monitor_error) {
      note.textContent = `Monitor problem: ${overview.monitor_error}`;
      note.classList.remove("hidden");
      note.classList.add("error");
    } else if (overview.mode === "demo") {
      note.textContent = "Demo replay active: generated traffic repeats every 30 seconds; the simulated attack starts 8 seconds in.";
      note.classList.remove("hidden");
      note.classList.remove("error");
    } else if (overview.mode === "pcap") {
      note.textContent = "Capture replay active.";
      note.classList.remove("hidden");
      note.classList.remove("error");
    } else {
      note.classList.add("hidden");
    }
  }
}

// ---- connections table ----------------------------------------------------

function renderConnections(sources) {
  const body = $("connections-body");
  if (!body) return;
  body.innerHTML = "";
  if (!sources.length) {
    const row = body.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 11;
    cell.className = "muted";
    cell.textContent = "No traffic observed yet";
    return;
  }
  for (const source of sources) {
    const row = body.insertRow();
    const ipCell = row.insertCell();
    ipCell.className = "ip";
    ipCell.textContent = source.ip;
    const typeCell = row.insertCell();
    const tag = document.createElement("span");
    tag.className = source.blocked ? "tag blocked" : source.peer ? "tag peer" : "tag unsolicited";
    tag.textContent = source.blocked ? "blocked" : source.peer ? "peer" : "unsolicited";
    typeCell.appendChild(tag);
    row.insertCell().textContent = source.unsolicited_rate.toFixed(1);
    row.insertCell().textContent = source.peak_rate;
    row.insertCell().textContent = source.unique_ports;
    row.insertCell().textContent = fmtBytes(source.avg_size);
    row.insertCell().textContent = `${Math.round(source.syn_ratio * 100)}%`;
    row.insertCell().textContent = fmtNumber(source.total_events);
    row.insertCell().textContent = fmtBytes(source.total_bytes);
    row.insertCell().textContent = fmtTime(source.last_seen);
    const actions = row.insertCell();
    actions.className = "actions";
    const button = document.createElement("button");
    button.className = `small ${source.blocked ? "" : "danger"}`;
    button.textContent = source.blocked ? "Unblock" : "Block";
    button.dataset.ip = source.ip;
    button.dataset.action = source.blocked ? "unblock" : "block";
    actions.appendChild(button);
  }
}

async function loadConnections() {
  try {
    const response = await fetch("/api/connections");
    if (!response.ok) return;
    const payload = await response.json();
    renderConnections(payload.sources || []);
  } catch {
    /* dashboard polls; transient failures are fine */
  }
}

// ---- blocklist ------------------------------------------------------------

function renderBlocked(entries) {
  const list = $("blocked-list");
  if (!list) return;
  list.innerHTML = "";
  if (!entries.length) {
    const item = document.createElement("li");
    item.className = "empty";
    item.textContent = "No addresses blocked";
    list.appendChild(item);
    return;
  }
  for (const entry of entries) {
    const item = document.createElement("li");
    item.className = "high";
    const expires = entry.until ? `until ${fmtTime(entry.until)}` : "until removed";
    item.innerHTML = `
      <div><span class="tag blocked">blocked</span> <strong class="ip"></strong>
        <span class="when"></span></div>
      <div class="reasons"></div>`;
    item.querySelector(".ip").textContent = entry.ip;
    item.querySelector(".when").textContent = `${entry.automatic ? "automatic" : "manual"}, ${expires}`;
    item.querySelector(".reasons").textContent = entry.reason || "";
    const button = document.createElement("button");
    button.className = "small";
    button.textContent = "Unblock";
    button.dataset.ip = entry.ip;
    button.dataset.action = "unblock";
    item.querySelector("div").appendChild(button);
    list.appendChild(item);
  }
}

async function loadBlocked() {
  try {
    const response = await fetch("/api/blocked");
    if (!response.ok) return;
    const payload = await response.json();
    renderBlocked(payload.blocked || []);
  } catch {
    /* ignore transient errors */
  }
}

// ---- detections feed ------------------------------------------------------

function renderAlerts() {
  const list = $("alerts");
  if (!list) return;
  list.innerHTML = "";
  if (!state.alerts.length) {
    const item = document.createElement("li");
    item.className = "empty";
    item.textContent = "No detections yet";
    list.appendChild(item);
    return;
  }
  for (const alert of state.alerts) {
    const item = document.createElement("li");
    item.className = alert.threat_level || "low";
    item.innerHTML = `
      <div><strong class="what"></strong> <span class="when"></span></div>
      <div class="reasons"></div>`;
    item.querySelector(".what").textContent = alert.scope === "global"
      ? "Traffic flood"
      : `Suspicious source ${alert.ip}`;
    item.querySelector(".when").textContent =
      `${alert.threat_level} · ${Math.round(alert.confidence * 100)}% · ${fmtTime(alert.timestamp)}`;
    item.querySelector(".reasons").textContent = (alert.reasons || []).join("; ");
    list.appendChild(item);
  }
}

function addAlert(alert) {
  // Keep the server's detection timestamp; only fall back to now if absent.
  const stamped = alert && alert.timestamp ? alert : { ...alert, timestamp: Date.now() / 1000 };
  state.alerts.unshift(stamped);
  state.alerts = state.alerts.slice(0, 50);
  renderAlerts();
}

// ---- actions --------------------------------------------------------------

async function sendAction(path, payload, successMessage) {
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      toast("Action failed", body.error || `HTTP ${response.status}`, "danger");
      return null;
    }
    toast(successMessage, payload.ip || "", "ok");
    loadConnections();
    loadBlocked();
    return body;
  } catch (error) {
    toast("Action failed", String(error), "danger");
    return null;
  }
}

function onTableClick(event) {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const { action, ip } = button.dataset;
  if (action === "block") {
    sendAction("/api/block", { ip }, "Address blocked");
  } else if (action === "unblock") {
    sendAction("/api/unblock", { ip }, "Address unblocked");
  }
}

// ---- socket ---------------------------------------------------------------

function setConnected(connected) {
  const element = $("connection");
  if (!element) return;
  element.classList.toggle("connected", connected);
  element.classList.toggle("disconnected", !connected);
  element.lastChild.textContent = connected ? "connected" : "reconnecting…";
}

function applyState(payload) {
  if (payload.overview) state.overview = payload.overview;
  if (Array.isArray(payload.history)) state.history = payload.history;
  renderOverview();
  renderChart();
}

function connect() {
  const socket = io({ transports: ["polling", "websocket"] });
  socket.on("connect", () => setConnected(true));
  socket.on("disconnect", () => setConnected(false));
  socket.on("connect_error", () => setConnected(false));
  socket.on("state", applyState);
  socket.on("stats", applyState);
  socket.on("detection", (alert) => {
    addAlert(alert);
    const what = alert.scope === "global" ? "Traffic flood detected" : `Suspicious source ${alert.ip}`;
    toast(what, (alert.reasons || []).join("; "), alert.threat_level === "low" ? "" : "danger");
  });
  socket.on("ip_blocked", () => loadBlocked());
  socket.on("ip_unblocked", () => loadBlocked());
  return socket;
}

// ---- startup --------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initChart();
  renderAlerts();
  loadConnections();
  loadBlocked();

  $("theme-toggle").addEventListener("click", toggleTheme);
  $("connections-body").addEventListener("click", onTableClick);
  $("blocked-list").addEventListener("click", onTableClick);
  $("refresh-btn").addEventListener("click", () => {
    loadConnections();
    loadBlocked();
  });
  $("reset-btn").addEventListener("click", async () => {
    await sendAction("/api/reset", {}, "Counters reset");
    state.alerts = [];
    renderAlerts();
  });
  $("export-btn").addEventListener("click", () => {
    const link = document.createElement("a");
    link.href = "/api/export/detections";
    link.download = "ddos-detections.json";
    link.click();
  });

  connect();
  setInterval(loadConnections, 2000);
});
