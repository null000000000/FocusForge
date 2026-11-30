const CIRCUMFERENCE = 2 * Math.PI * 96; // 603.19
let selectedAppMode = "MINIMIZE";
let selectedLockType = "TIMER";
let cachedWebRules = [];
let cachedApps = [];

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 2600);
}

function formatTime(sec) {
  const s = Math.max(0, Math.floor(sec));
  const h = String(Math.floor(s / 3600)).padStart(2, "0");
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const r = String(s % 60).padStart(2, "0");
  return `${h}:${m}:${r}`;
}

// Navigation
function switchView(viewName) {
  const btn = document.querySelector(`.nav-btn[data-view="${viewName}"]`);
  const view = document.getElementById(`view-${viewName}`);
  if (!btn || !view) return;
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
  document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
  btn.classList.add("active");
  view.classList.add("active");
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

const initialView = new URLSearchParams(window.location.search).get("view");
if (initialView) switchView(initialView);

// Duration presets
document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    document.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    document.getElementById("custom-mins").value = chip.dataset.mins;
  });
});

// App mode segmented
document.querySelectorAll("#app-mode-seg .seg-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    document.querySelectorAll("#app-mode-seg .seg-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    selectedAppMode = btn.dataset.mode;
    if (window.pywebview?.api) {
      await window.pywebview.api.set_app_mode(selectedAppMode);
    }
  });
});

// Lock type segmented
document.querySelectorAll("#lock-type-seg .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#lock-type-seg .seg-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    selectedLockType = btn.dataset.lock;
  });
});

// Start / Stop session
document.getElementById("btn-start").addEventListener("click", async () => {
  const mins = parseInt(document.getElementById("custom-mins").value, 10);
  const appMode = document.getElementById("app-mode-select").value;
  const lockType = document.getElementById("lock-type-select").value;
  if (!mins || mins <= 0) return showToast("Enter a valid duration");
  const res = await window.pywebview.api.start_session(mins, lockType, appMode);
  if (!res.ok) return showToast(res.error || "Cannot start session");
  if (res.challenge) {
    document.getElementById("modal-code").textContent = res.challenge;
    document.getElementById("modal-backdrop").classList.remove("hidden");
  }
  await refreshState();
});

document.getElementById("btn-stop").addEventListener("click", async () => {
  const secret = document.getElementById("unlock-secret-input").value.trim();
  const res = await window.pywebview.api.stop_session(secret);
  if (!res.ok) return showToast(res.error || "Session is locked");
  document.getElementById("unlock-secret-input").value = "";
  showToast("Session unlocked");
  await refreshState();
});

document.getElementById("modal-close").addEventListener("click", () => {
  document.getElementById("modal-backdrop").classList.add("hidden");
});

// Focus Desktop Workspace
document.getElementById("btn-focus-desktop").addEventListener("click", async () => {
  document.getElementById("focus-desktop").classList.remove("hidden");
  renderFocusDesktop();
  await window.pywebview.api.toggle_focus_desktop(true);
});

document.getElementById("btn-exit-fd").addEventListener("click", async () => {
  document.getElementById("focus-desktop").classList.add("hidden");
  await window.pywebview.api.toggle_focus_desktop(false);
});

function renderFocusDesktop() {
  const grid = document.getElementById("fd-grid");
  const taskbar = document.getElementById("fd-taskbar-apps");
  if (cachedApps.length === 0) {
    grid.innerHTML = `<div class="muted">No allowed apps configured.</div>`;
    taskbar.innerHTML = "";
    return;
  }
  grid.innerHTML = cachedApps
    .map(
      (a) => `
      <div class="fd-tile" onclick="launchApp(${a.id})">
        <span class="tag">APP</span>
        <div class="fd-tile-name">${a.display_name}</div>
      </div>`
    )
    .join("");
  taskbar.innerHTML = cachedApps
    .map(
      (a) => `
      <button class="btn-icon" onclick="launchApp(${a.id})">${a.display_name}</button>`
    )
    .join("");
}

setInterval(() => {
  const clk = document.getElementById("fd-clock");
  if (clk) clk.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}, 1000);

window.launchApp = async (appId) => {
  const res = await window.pywebview.api.launch_allowed_app(appId);
  if (!res.ok) showToast(res.error || "Could not launch app");
};

// Web Control
document.getElementById("web-whitelist-toggle").addEventListener("change", async (e) => {
  const res = await window.pywebview.api.set_web_whitelist_only(e.target.checked);
  if (!res.ok) {
    e.target.checked = !e.target.checked;
    showToast(res.error || "Cannot update while locked");
  }
});

document.getElementById("btn-add-web").addEventListener("click", async () => {
  const pattern = document.getElementById("web-pattern-input").value.trim();
  const ruleType = document.getElementById("web-rule-type").value;
  if (!pattern) return;
  const res = await window.pywebview.api.add_web_rule(pattern, ruleType);
  if (!res.ok) return showToast(res.error || "Failed to add rule");
  document.getElementById("web-pattern-input").value = "";
  await refreshRulesAndApps();
});

document.getElementById("web-search").addEventListener("input", renderWebRules);

function renderWebRules() {
  const q = document.getElementById("web-search").value.trim().toLowerCase();
  const list = document.getElementById("web-list");
  const filtered = cachedWebRules.filter((r) => r.pattern.toLowerCase().includes(q));
  document.getElementById("web-count").textContent = `${filtered.length} rules`;
  list.innerHTML = filtered
    .map(
      (r) => `
      <div class="item-row">
        <div class="item-main">
          <span class="tag ${r.rule_type === "BLOCK" ? "block" : ""}">${r.rule_type}</span>
          <span>${r.pattern}</span>
        </div>
        <button class="btn-icon" onclick="deleteWebRule(${r.id})">Remove</button>
      </div>`
    )
    .join("");
}

window.deleteWebRule = async (id) => {
  const res = await window.pywebview.api.delete_web_rule(id);
  if (!res.ok) return showToast(res.error || "Cannot remove rule");
  await refreshRulesAndApps();
};

// App Control
document.getElementById("btn-browse-app").addEventListener("click", async () => {
  const res = await window.pywebview.api.browse_and_add_app();
  if (res.cancelled) return;
  if (!res.ok) return showToast(res.error || "Failed to add app");
  await refreshRulesAndApps();
});

document.getElementById("app-search").addEventListener("input", renderApps);

function renderApps() {
  const q = document.getElementById("app-search").value.trim().toLowerCase();
  const list = document.getElementById("app-list");
  const filtered = cachedApps.filter(
    (a) => a.display_name.toLowerCase().includes(q) || a.exe_name.toLowerCase().includes(q)
  );
  document.getElementById("app-count").textContent = `${filtered.length} apps`;
  list.innerHTML = filtered
    .map(
      (a) => `
      <div class="item-row">
        <div class="item-main">
          <span class="tag">EXE</span>
          <span>${a.display_name} <span class="muted">(${a.exe_name})</span></span>
        </div>
        <button class="btn-icon" onclick="deleteApp(${a.id})">Remove</button>
      </div>`
    )
    .join("");
}

window.deleteApp = async (id) => {
  const res = await window.pywebview.api.delete_app(id);
  if (!res.ok) return showToast(res.error || "Cannot remove app");
  await refreshRulesAndApps();
};

// State polling
async function refreshRulesAndApps() {
  if (!window.pywebview?.api) return;
  const data = await window.pywebview.api.get_rules_and_apps();
  cachedWebRules = data.web_rules || [];
  cachedApps = data.allowed_apps || [];
  document.getElementById("web-whitelist-toggle").checked = !!data.web_whitelist_only;
  renderWebRules();
  renderApps();
}

async function refreshState() {
  if (!window.pywebview?.api) return;
  const st = await window.pywebview.api.get_state();

  document.getElementById("ext-pill-text").textContent = st.extension_connected
    ? "Extension: Connected"
    : "Extension: Standby";
  document.getElementById("set-api").textContent = st.api_url;
  document.getElementById("set-db").textContent = st.db_path;
  document.getElementById("set-hosts").textContent = st.hosts_status;
  document.getElementById("set-ext").textContent = st.extension_path;

  const badge = document.getElementById("session-badge");
  const idleCard = document.getElementById("controls-idle");
  const activeCard = document.getElementById("controls-active");

  if (st.active) {
    badge.textContent = "ACTIVE";
    badge.classList.add("active");
    idleCard.classList.add("hidden");
    activeCard.classList.remove("hidden");
    document.getElementById("timer-display").textContent = formatTime(st.remaining_seconds);
    const fdTimer = document.getElementById("fd-timer");
    if (fdTimer) fdTimer.textContent = formatTime(st.remaining_seconds);
    document.getElementById("active-lock-info").textContent = `LOCKED • ${st.lock_type}`;
    document.getElementById("unlock-secret-input").classList.toggle("hidden", st.lock_type !== "RANDOM_TEXT");
  } else {
    badge.textContent = "READY";
    badge.classList.remove("active");
    idleCard.classList.remove("hidden");
    activeCard.classList.add("hidden");
  }

  const mon = await window.pywebview.api.get_monitor_stats();
  document.getElementById("kpi-time-saved").textContent = `${mon.time_saved_minutes}m`;
  document.getElementById("kpi-focus-rate").textContent = `${mon.focus_rate_pct}%`;
  document.getElementById("kpi-blocked-apps").textContent = String(mon.blocked_apps);
  document.getElementById("kpi-blocked-web").textContent = String(mon.blocked_web);
  document.getElementById("monitor-count").textContent = `${mon.recent_events.length} events`;

  const list = document.getElementById("monitor-list");
  if (mon.recent_events.length === 0) {
    list.innerHTML = `<div class="muted" style="padding: 12px;">No activity recorded yet. Start Focus Mode to track apps, searches, and blocked distractions.</div>`;
  } else {
    list.innerHTML = mon.recent_events
      .map(
        (ev) => `
        <div class="item-row">
          <div class="item-main">
            <span class="tag ${ev.event_type.startsWith("BLOCKED") ? "block" : ""}">${ev.event_type}</span>
            <span>${ev.target} <span class="muted">${ev.detail || ""}</span></span>
          </div>
          <span class="muted">${ev.created_at.slice(11, 19)}</span>
        </div>`
      )
      .join("");
  }
}

window.addEventListener("pywebviewready", async () => {
  await refreshRulesAndApps();
  await refreshState();
  setInterval(refreshState, 1000);
});
