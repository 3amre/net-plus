/**
 * web/js/app.js — NetPulse Master Vanilla ES6+ Frontend Controller
 * ============================================================================
 * Zero external frameworks (no React/Vue/jQuery). Demonstrates:
 *   1. Async/await Fetch API communication with the Python REST backend
 *   2. Stateless Bearer token persistence in sessionStorage
 *   3. XSS-safe DOM rendering via `escapeHtml()`
 *   4. Live filtering, probing, alert acknowledgment, and Reference Pack browsing
 */

"use strict";

const state = {
  token: sessionStorage.getItem("netpulse_token") || null,
  user: JSON.parse(sessionStorage.getItem("netpulse_user") || "null"),
  devices: [],
  referenceFiles: [],
  activeRefFile: null,
};

// ---------------------------------------------------------------------------
// DOM Helpers & XSS Sanitization
// ---------------------------------------------------------------------------

const $ = (selector) => document.querySelector(selector);

/**
 * Escape untrusted strings before inserting into innerHTML.
 * Prevents Stored/Reflected Cross-Site Scripting (XSS) if a device note or
 * alert message contains `<script>` or HTML metacharacters.
 */
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(message, isError = false) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.style.borderColor = isError ? "var(--red)" : "var(--accent)";
  toast.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.add("hidden"), 3400);
}

/**
 * Wrapper around native `fetch()` that attaches JSON headers and Bearer token.
 * Automatically prompts login modal on HTTP 401 Unauthorized.
 */
async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  if (state.token) {
    headers["Authorization"] = `Bearer ${state.token}`;
  }

  const response = await fetch(url, { ...options, headers });
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    if (response.status === 401) {
      openModal("modal-login");
    }
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

// ---------------------------------------------------------------------------
// Authentication UI State
// ---------------------------------------------------------------------------

function updateAuthUI() {
  const badge = $("#auth-status");
  const btn = $("#btn-auth-modal");
  if (state.token && state.user) {
    badge.textContent = `${state.user.username} (${state.user.role})`;
    badge.classList.add("authenticated");
    btn.textContent = "Sign Out";
  } else {
    badge.textContent = "Read-Only Guest";
    badge.classList.remove("authenticated");
    btn.textContent = "Sign In (Admin)";
  }
}

function setSession(token, user) {
  state.token = token;
  state.user = user;
  if (token && user) {
    sessionStorage.setItem("netpulse_token", token);
    sessionStorage.setItem("netpulse_user", JSON.stringify(user));
  } else {
    sessionStorage.removeItem("netpulse_token");
    sessionStorage.removeItem("netpulse_user");
  }
  updateAuthUI();
}

function openModal(id) {
  $(`#${id}`).classList.remove("hidden");
}

function closeModal(id) {
  $(`#${id}`).classList.add("hidden");
}

// ---------------------------------------------------------------------------
// Health, System Telemetry, Devices & Alerts
// ---------------------------------------------------------------------------

async function loadHealth() {
  const pill = $("#health-pill");
  const text = $("#health-text");
  try {
    const data = await apiFetch("/api/health");
    pill.className = "pill pill-healthy";
    text.textContent = `API Healthy · Py ${data.python_version} · Up ${data.uptime_seconds}s`;
    $("#kpi-alerts").textContent = data.database?.unacknowledged_alerts ?? 0;
  } catch (err) {
    pill.className = "pill pill-error";
    text.textContent = `API Error: ${err.message}`;
  }
}

async function loadSystemMetrics() {
  try {
    const m = await apiFetch("/api/system-metrics");
    $("#sys-os").textContent = `${m.os} ${m.architecture}`;
    $("#sys-cpu").textContent = `${m.cpu_cores} cores`;
    const ramPct = m.memory?.used_percent;
    $("#sys-ram").textContent = ramPct !== null && ramPct !== undefined ? `${ramPct}%` : "N/A";
    $("#sys-disk").textContent = `${m.disk.used_percent}% (${m.disk.free_gb} GB free)`;
    $("#sys-py").textContent = m.python_version;
  } catch (err) {
    showToast(`Failed to read local OS metrics: ${err.message}`, true);
  }
}

async function loadDevices() {
  const q = encodeURIComponent($("#filter-search").value.trim());
  const type = encodeURIComponent($("#filter-type").value);
  const status = encodeURIComponent($("#filter-status").value);

  try {
    const data = await apiFetch(`/api/devices?q=${q}&type=${type}&status=${status}`);
    state.devices = data.devices || [];
    const s = data.summary || {};

    $("#kpi-total").textContent = s.total ?? 0;
    $("#kpi-online").textContent = s.online ?? 0;
    $("#kpi-offline").textContent = (s.offline ?? 0) + (s.degraded ?? 0);
    $("#kpi-latency").textContent = s.avg_latency_ms !== null ? `${s.avg_latency_ms} ms` : "--";
    $("#device-count-label").textContent = `${state.devices.length} shown / ${s.total ?? 0} total`;

    renderDevicesTable();
  } catch (err) {
    showToast(`Error loading devices: ${err.message}`, true);
  }
}

function renderDevicesTable() {
  const tbody = $("#devices-tbody");
  if (!state.devices.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted center">No matching devices found.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.devices
    .map((d) => {
      const lat = d.latency_ms !== null && d.latency_ms !== undefined ? `${d.latency_ms} ms` : "--";
      return `
        <tr>
          <td>
            <strong>${escapeHtml(d.hostname)}</strong>
            <div class="muted" style="font-size:0.75rem">${escapeHtml(d.notes || "")}</div>
          </td>
          <td><code>${escapeHtml(d.ip_address)}:${escapeHtml(d.port)}</code></td>
          <td>
            <span>${escapeHtml(d.device_type)}</span>
            <div class="muted" style="font-size:0.75rem">mode: ${escapeHtml(d.probe_mode)} · ${escapeHtml(d.environment)}</div>
          </td>
          <td>${escapeHtml(d.location)}</td>
          <td><span class="status-badge status-${escapeHtml(d.status)}">${escapeHtml(d.status)}</span></td>
          <td><code>${escapeHtml(lat)}</code></td>
          <td>
            <div class="action-group">
              <button class="btn btn-secondary btn-xs btn-probe" data-id="${d.id}" type="button">Probe</button>
              <button class="btn btn-danger btn-xs btn-delete" data-id="${d.id}" data-host="${escapeHtml(d.hostname)}" type="button">Delete</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");
}

async function probeDeviceById(id) {
  if (!state.token) {
    showToast("Sign in as admin to execute live probes.", true);
    openModal("modal-login");
    return;
  }

  $("#probe-console").textContent = `Probing device #${id}...`;
  try {
    const data = await apiFetch(`/api/devices/${id}/probe`, {
      method: "POST",
      body: JSON.stringify({ timeout: 1.8 }),
    });
    $("#probe-console").textContent = JSON.stringify(data.probe_result, null, 2);
    showToast(`${data.device.hostname}: ${data.probe_result.status} (${data.probe_result.latency_ms} ms)`);
    await Promise.all([loadDevices(), loadAlerts(), loadHealth()]);
  } catch (err) {
    $("#probe-console").textContent = `Probe error: ${err.message}`;
    showToast(err.message, true);
  }
}

async function deleteDeviceById(id, hostname) {
  if (!state.token) {
    showToast("Sign in as admin to delete devices.", true);
    openModal("modal-login");
    return;
  }
  try {
    await apiFetch(`/api/devices/${id}`, { method: "DELETE" });
    showToast(`Deleted ${hostname}`);
    await Promise.all([loadDevices(), loadAlerts(), loadHealth()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadAlerts() {
  try {
    const data = await apiFetch("/api/alerts?limit=25");
    const alerts = data.alerts || [];
    const container = $("#alerts-list");

    if (!alerts.length) {
      container.innerHTML = `<p class="muted">No alerts recorded.</p>`;
      return;
    }

    container.innerHTML = alerts
      .map((a) => {
        const ackBadge = a.acknowledged
          ? `<span class="muted" style="font-size:0.75rem">Acknowledged</span>`
          : `<button class="btn btn-ghost btn-xs btn-ack" data-id="${a.id}" type="button">Ack</button>`;
        return `
          <div class="alert-item">
            <div class="alert-top">
              <div>
                <span class="status-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
                <strong style="margin-left:0.35rem">${escapeHtml(a.hostname)}</strong>
              </div>
              ${ackBadge}
            </div>
            <p class="alert-msg">${escapeHtml(a.message)}</p>
            <div class="muted" style="font-size:0.72rem;margin-top:0.25rem">${escapeHtml(a.created_at)}</div>
          </div>
        `;
      })
      .join("");
  } catch (err) {
    showToast(`Error loading alerts: ${err.message}`, true);
  }
}

// ---------------------------------------------------------------------------
// Reference Pack Explorer (Java, Linux, Cisco CCNP)
// ---------------------------------------------------------------------------

async function loadReferenceFiles() {
  try {
    const data = await apiFetch("/api/reference-files");
    state.referenceFiles = data.files || [];
    const listEl = $("#ref-file-list");

    if (!state.referenceFiles.length) {
      listEl.innerHTML = `<p class="muted">No reference files found.</p>`;
      return;
    }

    // Group files by category directory (java-springboot, linux-admin, cisco-ccnp)
    const groups = {};
    for (const file of state.referenceFiles) {
      if (!groups[file.category]) groups[file.category] = [];
      groups[file.category].push(file);
    }

    listEl.innerHTML = Object.entries(groups)
      .map(([cat, files]) => {
        const buttons = files
          .map(
            (f) =>
              `<button class="ref-item-btn" data-path="${escapeHtml(f.path)}" type="button">${escapeHtml(f.name)}</button>`
          )
          .join("");
        return `<div class="ref-group-title">${escapeHtml(cat)}</div>${buttons}`;
      })
      .join("");

    // Automatically display the first file
    selectReferenceFile(state.referenceFiles[0].path);
  } catch (err) {
    showToast(`Could not load reference pack: ${err.message}`, true);
  }
}

function selectReferenceFile(path) {
  const file = state.referenceFiles.find((f) => f.path === path);
  if (!file) return;
  state.activeRefFile = file;

  document.querySelectorAll(".ref-item-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.path === path);
  });

  $("#ref-active-title").textContent = file.path;
  $("#ref-active-meta").textContent = `${file.category} · ${file.size_bytes} bytes`;
  $("#ref-code-view").textContent = file.content;
}

// ---------------------------------------------------------------------------
// Event Wiring
// ---------------------------------------------------------------------------

function bindEvents() {
  // Tab switching
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
    });
  });

  // Auth button
  $("#btn-auth-modal").addEventListener("click", () => {
    if (state.token) {
      setSession(null, null);
      showToast("Signed out.");
    } else {
      openModal("modal-login");
    }
  });

  $("#btn-demo-fill").addEventListener("click", () => {
    $("#login-username").value = "admin";
    $("#login-password").value = "NetPulse2026!";
  });

  $("#form-login").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const data = await apiFetch("/api/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("#login-username").value.trim(),
          password: $("#login-password").value,
        }),
      });
      setSession(data.token, data.user);
      closeModal("modal-login");
      showToast(`Signed in as ${data.user.username}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Add device modal
  $("#btn-open-add").addEventListener("click", () => {
    if (!state.token) {
      showToast("Sign in as admin to add devices.", true);
      openModal("modal-login");
      return;
    }
    openModal("modal-add");
  });

  $("#form-add-device").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const payload = {
        hostname: $("#add-hostname").value.trim(),
        ip_address: $("#add-ip").value.trim(),
        port: Number($("#add-port").value),
        device_type: $("#add-type").value,
        probe_mode: $("#add-mode").value,
        environment: $("#add-env").value,
        location: $("#add-location").value.trim(),
        notes: $("#add-notes").value.trim(),
      };
      const data = await apiFetch("/api/devices", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      closeModal("modal-add");
      $("#form-add-device").reset();
      showToast(`Added ${data.device.hostname}`);
      await Promise.all([loadDevices(), loadHealth()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Modal close buttons
  document.querySelectorAll(".modal-close").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
  });

  // Filters
  $("#filter-search").addEventListener("input", () => loadDevices());
  $("#filter-type").addEventListener("change", () => loadDevices());
  $("#filter-status").addEventListener("change", () => loadDevices());

  // Probe All visible
  $("#btn-probe-all").addEventListener("click", async () => {
    if (!state.token) {
      showToast("Sign in as admin to run probes.", true);
      openModal("modal-login");
      return;
    }
    for (const dev of state.devices) {
      await probeDeviceById(dev.id);
    }
  });

  // Event delegation for Device Table buttons
  $("#devices-tbody").addEventListener("click", (e) => {
    const probeBtn = e.target.closest(".btn-probe");
    if (probeBtn) {
      probeDeviceById(probeBtn.dataset.id);
      return;
    }
    const delBtn = e.target.closest(".btn-delete");
    if (delBtn) {
      deleteDeviceById(delBtn.dataset.id, delBtn.dataset.host);
    }
  });

  // Event delegation for Alert Ack
  $("#alerts-list").addEventListener("click", async (e) => {
    const ackBtn = e.target.closest(".btn-ack");
    if (!ackBtn) return;
    if (!state.token) {
      showToast("Sign in as admin to acknowledge alerts.", true);
      openModal("modal-login");
      return;
    }
    try {
      await apiFetch(`/api/alerts/${ackBtn.dataset.id}/ack`, { method: "POST" });
      showToast("Alert acknowledged");
      await Promise.all([loadAlerts(), loadHealth()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Reference Pack sidebar delegation
  $("#ref-file-list").addEventListener("click", (e) => {
    const itemBtn = e.target.closest(".ref-item-btn");
    if (itemBtn) selectReferenceFile(itemBtn.dataset.path);
  });

  $("#btn-copy-ref").addEventListener("click", async () => {
    if (!state.activeRefFile) return;
    try {
      await navigator.clipboard.writeText(state.activeRefFile.content);
      showToast(`Copied ${state.activeRefFile.name}`);
    } catch {
      showToast("Clipboard unavailable in this browser context", true);
    }
  });

  $("#btn-refresh-sys").addEventListener("click", loadSystemMetrics);
  $("#btn-refresh-alerts").addEventListener("click", loadAlerts);
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

async function init() {
  updateAuthUI();
  bindEvents();
  await Promise.all([
    loadHealth(),
    loadSystemMetrics(),
    loadDevices(),
    loadAlerts(),
    loadReferenceFiles(),
  ]);
  // Refresh API health every 15 seconds automatically.
  setInterval(loadHealth, 15000);
}

document.addEventListener("DOMContentLoaded", init);
