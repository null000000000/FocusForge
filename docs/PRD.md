# FocusForge — Product Requirements Document (PRD)

**Repository:** `https://github.com/null000000000/FocusForge`  
**Active Branch:** `feature/architecture-v2`  
**Target OS:** Windows 10 Pro (Build 19045, 64-bit) / Windows 11  
**Design System:** Strict Monochrome (`#000000`, `#111111`, `#242424`, `#808080`, `#D1D1D1`, `#FFFFFF`)

---

## 1. Product Vision
FocusForge is a lightweight, local-first Windows distraction-blocking environment for a single user. It merges **Website Whitelisting** (like Cold Turkey Blocker) and **Application Allowlisting** (like Cold Turkey Micromanager) into one unified desktop application with an independent background daemon.

---

## 2. Core Architecture (Single Source of Truth)
- **Independent Daemon (`focusforge/service/daemon.py`):** Sole owner of runtime state, `LifecycleManager`, `SessionRepository`, `AppEnforcer`, `HostsEnforcer`, and `LocalApiServer` (`127.0.0.1:48921`).
- **Named Pipe IPC (`focusforge/service/ipc.py`):** Authoritative communication channel between the UI and Daemon.
- **Desktop UI (`focusforge/ui/app.py` + `focusforge/ui/web/`):** Stateless `pywebview` (Edge WebView2) monochrome interface. Closing the UI never stops the Daemon or an active session.
- **Browser Extension (`extension/`):** Chromium MV3 extension for Brave & Chrome polling `/policy` and posting `/heartbeat`.

---

## 3. Phases & Milestones

### Milestone 1 — Core, IPC & Lifecycle Stability (Completed Baseline)
- SQLite WAL schema & repositories (`ProfileRepository`, `AllowedAppRepository`, `WebRuleRepository`, `SessionRepository`).
- `LifecycleManager` (`IDLE -> READY -> ACTIVE -> PAUSED -> STOPPING -> STOPPED`).
- `IPCClient` routing for all `FocusForgeBridge` operations.

### Milestone 2 — Application & Website Enforcement Hardening
- **M2.1:** Canonical executable path validation in `launch_allowed_app(app_id)` (`shell=False`).
- **M2.2:** Process tree classification (`AppEnforcer`) protecting Windows system processes, `FocusForge`, and `msedgewebview2.exe`.
- **M2.3:** Loopback API security (`127.0.0.1:48921`, origin restriction, request body draining).

### Milestone 3 — Strict Monochrome UI/UX & Focus Desktop
- **M3.1:** Strict 6-token monochrome palette across all screens (Overview Monitor, Web Control, App Control, Settings).
- **M3.2:** `FOCUSFORGE DESKTOP` workspace overlay with custom taskbar, allowed-app launcher, and `DesktopRestorationManager`.

### Milestone 4 — Packaging, Autostart & Daily-Driver Polish
- **M4.1:** `pyproject.toml` dependency completeness (`psutil`, `pywebview`, `pywin32`).
- **M4.2:** Reliable `AtLogOn` Task Scheduler scripts (`scripts/install_autostart.ps1` / `uninstall_autostart.ps1`).
- **M4.3:** Automated unit, extension, and lifecycle regression suite.
