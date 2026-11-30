# FocusForge — Product Requirements & Architecture Document (PRD v2.0)

**Repository:** `https://github.com/null000000000/FocusForge`  
**Active Branch:** `feature/architecture-v2`  
**Target OS:** Microsoft Windows 10 Pro 22H2 (Build 19045, 64-bit) & Windows 11  
**User Model:** Single-user, local-first personal productivity environment (zero SaaS, zero cloud accounts)  
**Design System:** Strict Monochrome (`#000000`, `#111111`, `#242424`, `#808080`, `#D1D1D1`, `#FFFFFF`)

---

## 1. Product Vision & Scope

FocusForge replaces two separate paid tools (**Cold Turkey Blocker** + **Cold Turkey Micromanager**) with a single, lightweight, local-first Windows application tailored for deep-work sessions on an 8GB RAM machine.

### Core Equation
$$\text{Access} = \text{AppAllowed} \land \text{WebsiteAllowed}$$

### Explicit Non-Goals (Out of Scope)
- Pomodoro timers, break schedulers, calendar scheduling, or cloud sync (handled externally by Chronos).
- Multi-user/enterprise SaaS dashboards or kernel-mode drivers.
- Permanent replacement of the Windows Shell or disabling Windows Defender / UAC / Task Manager.

---

## 2. Current Codebase Audit (Verified Baseline on `feature/architecture-v2`)

Rather than rebuilding from scratch, we preserve the tested foundation and fix the exact defects verified by live runtime probing:

### What Already Works (Preserve)
- **`focusforge/core/`** (`database.py`, `models.py`, `repositories.py`, `lock_manager.py`, `web_matcher.py`): SQLite WAL persistence, PBKDF2 lock hashing (`NONE`, `TIMER`, `RANDOM_TEXT`), URL/domain/path specificity matcher.
- **`focusforge/service/`** (`daemon.py`, `ipc.py`, `api_server.py`, `app_enforcer.py`, `hosts_enforcer.py`, `tamper_guard.py`): Single-instance `Local\FocusForgeDaemon` mutex, Windows Named Pipe IPC (`\\.\pipe\FocusForgeIPC`) with current-user SID `SECURITY_ATTRIBUTES`, UWP + child-process `AppEnforcer`, backup/restore `HostsEnforcer`, and `TamperGuard`.
- **`extension/`** (`manifest.json`, `background.js`, `matcher.js`, `blocked.html/js/css`): Chromium MV3 extension for Brave & Chrome (`26/26` Node tests + full Python/JS matcher parity).

### Verified Defects to Fix (P0–P2)
| ID | Severity | File(s) | Verified Root Cause |
|---|---|---|---|
| **BUG-01** | **P0** | `focusforge/ui/app.py` | 8 of 11 `FocusForgeBridge` methods (`set_app_mode`, `set_web_whitelist_only`, `add_web_rule`, `delete_web_rule`, `launch_allowed_app`, `delete_app`, `start_session`, `stop_session`) call `self.ipc.request("cmd", {...})` with 2 args instead of `self._call(...)` -> raises `TypeError` on every call. |
| **BUG-02** | **P0** | `focusforge/ui/app.py` | `IPCCommandDispatcher` returns `{"ok": True, "data": {...}}`, but `get_state()` and `get_rules_and_apps()` read top-level keys instead of unwrapping `res["data"]` -> UI always shows `active: false` and empty lists. |
| **BUG-03** | **P0** | `focusforge/service/ipc.py`, `focusforge/ui/app.py` | Parameter & command mismatches: `unlock_session` expects `secret` (UI sent `candidate_secret`); `start_session` returns `generated_secret` (UI read `plaintext_challenge`); `delete_app` sent `remove_app` instead of `remove_allowed_app`; `launch_allowed_app` and `get_monitor_stats` are missing from `IPCCommandDispatcher`. |
| **BUG-04** | **P1** | `focusforge/service/local_api.py`, `api_server.py` | `local_api.py` is a dead duplicate; `daemon.py` uses `api_server.py`, which still sends wildcard `Access-Control-Allow-Origin: *` without origin filtering or extension token validation. |
| **BUG-05** | **P1** | `focusforge/core/lifecycle.py`, `desktop_restorer.py` | Both modules exist and have unit tests, but are never wired into `FocusForgeDaemon` or `FocusForgeBridge`. |
| **BUG-06** | **P2** | `extension/blocked.css`, `focusforge/ui/web/styles.css` | `extension/blocked.css` still contains forbidden purple/blue colors (`#7c3aed`, `#3b82f6`, `#93c5fd`, `#a5b4fc`, `#c4b5fd`); `styles.css` contains off-palette hexes. |

---

## 3. Target System Architecture (Single Source of Truth)

```mermaid
flowchart TD
    UI["Main UI & Focus Desktop Overlay (pywebview)"] <-->|Named Pipe IPC (Current-User SID ACL)| IPC["IPCServer + IPCCommandDispatcher"]
    IPC <--> DAEMON["Independent FocusForgeDaemon (Sole Authority)"]
    DAEMON --> FSM["LifecycleManager (IDLE/READY/ACTIVE/PAUSED/STOPPING/STOPPED)"]
    DAEMON --> DB[("SQLite WAL (focusforge.db)")]
    DAEMON --> APP["AppEnforcer (Win32 EnumWindows + SetWinEventHook + psutil)"]
    DAEMON --> TG["TamperGuard + HostsEnforcer (Optional Admin Fallback)"]
    DAEMON --> DRM["DesktopRestorationManager (Idempotent Backup/Restore)"]
    DAEMON --> API["LocalApiServer (127.0.0.1:48921, Restricted Origin + Token)"]
    API <-->|Poll /policy + POST /heartbeat| EXT["Chromium MV3 Extension (Brave & Chrome)"]
```

### Windows 10 Pro (22H2, Build 19045) Enforcement Matrix
| Layer | Mechanism | Privilege | Role & Honest Limitation |
|---|---|---|---|
| **App Detection & Response** | `SetWinEventHook(EVENT_OBJECT_SHOW)` + `EnumWindows` + `psutil` | Standard User | Detects & minimizes/terminates non-whitelisted windowed apps after launch; protects OS/FocusForge/WebView2 processes. Does **not** prevent headless process creation. |
| **App Execution Prevention (Optional)** | **AppLocker** (supported on all Win 10 2004+ editions incl. Pro via KB5024351+) | Administrator + `AppIDSvc` | True binary execution prevention. Must be explicitly opted-in by Admin in Audit mode first with Windows default-allow rules. |
| **Browser Web Control** | Chromium MV3 Extension (`webNavigation` + `tabs`) | Standard User | Primary URL/subdomain/path whitelist enforcement for Brave & Chrome. Future v2 upgrade: Chrome/Brave Native Messaging (`HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts`). |
| **Hosts Fallback (Optional)** | `HostsEnforcer` (`# FocusForge-Managed`) | Administrator | Fallback domain blocking; gracefully reports `UNAVAILABLE_NO_ADMIN` when non-elevated. |
| **Multi-App Kiosk (Optional)** | **Assigned Access** (Dedicated Standard Account) | Administrator + Separate Account | True OS-level restricted desktop; requires sign-out/sign-in. Never auto-configured on primary account. |
| **Shell Launcher** | *Not supported on Windows 10 Pro* | N/A | Excluded (Enterprise/Education/IoT only). |

---

## 4. Authoritative Named Pipe IPC Contract (`\\.\pipe\FocusForgeIPC`)

Every request is a JSON object `{"cmd": "<name>", ...}`. Every response is `{"ok": true, "data": ...}` or `{"ok": false, "error": "...", "error_type": "..."}`.

| Command | Payload Fields | Response `data` |
|---|---|---|
| `get_status` | `{}` | 16-field `SessionStatus` + explicit enforcement flags (`DETECTION_ONLY`, `WEBSITE_ENFORCEMENT_ACTIVE`, `ENFORCEMENT_DEGRADED`) |
| `get_profile` | `{}` | `{"profile": ..., "allowed_apps": [...], "web_rules": [...]}` |
| `update_profile` | `app_enforcement_mode?`, `web_whitelist_only?`, `name?` | Updated `FocusProfile` |
| `add_allowed_app` | `display_name`, `exe_name`, `exe_path?`, `allow_children?` | Created `AllowedApp` |
| `remove_allowed_app` | `app_id` | `{"removed_id": int}` |
| `launch_allowed_app` | `app_id` | Resolves `app_id` in `AllowedAppRepository`, canonicalizes path, launches with `shell=False` |
| `add_web_rule` | `pattern`, `rule_type` (`ALLOW`\|`BLOCK`) | Created `WebRule` |
| `remove_web_rule` | `rule_id` | `{"removed_id": int}` |
| `start_session` | `duration_seconds`, `lock_type`, `lock_secret?` | `SessionStatus` + top-level `generated_secret` |
| `unlock_session` | `secret?`, `session_id?` | `SessionStatus` + `session_status` |
| `get_monitor_stats` | `{}` | Actual focus duration (from `focus_sessions` timestamps) + blocked counts + explicitly labeled estimated time saved |

---

## 5. Strict Monochrome Design System

Only these 6 hex tokens are permitted across `focusforge/ui/web/` and `extension/blocked.css`:

| Token | Hex | Usage |
|---|---|---|
| Pure Black | `#000000` | Root canvas background |
| Obsidian | `#111111` | Primary cards, sidebar, taskbar |
| Dark Gray | `#242424` | Borders, secondary surfaces, inputs |
| Medium Gray | `#808080` | Secondary labels, muted metadata |
| Light Gray | `#D1D1D1` | Secondary text, progress fill, subtle highlights |
| Pure White | `#FFFFFF` | Primary text, primary CTAs, active nav/badges |

---

## 6. Execution Roadmap & Milestones (Continuing from Current Branch)

### Milestone 1 — Repair IPC Glue & Remove Dead Duplicates (P0)
- Fix all 11 `FocusForgeBridge` methods in `focusforge/ui/app.py` to use `self._call(...)`, unwrap `res["data"]`, and match exact `IPCCommandDispatcher` parameter names (`secret`, `generated_secret`, `remove_allowed_app`).
- Add `launch_allowed_app` (authoritative `app_id` lookup + `shell=False`) and `get_monitor_stats` (real session timestamps + blocked counts) to `focusforge/service/ipc.py`.
- Wire `LifecycleManager` and `DesktopRestorationManager` into `FocusForgeDaemon`.
- Remove dead duplicate `focusforge/service/local_api.py` (consolidate on `api_server.py`).
- **Exit Gate:** Live IPC round-trip tests pass for every single `FocusForgeBridge` method (`0` TypeErrors, `0` silent empty lists).

### Milestone 2 — Local API Security & Extension Parity (P1)
- Replace wildcard CORS (`*`) in `focusforge/service/api_server.py` with strict `chrome-extension://` / `http://127.0.0.1` origin checks + optional local auth token.
- Expose honest enforcement state flags (`DETECTION_ONLY`, `WEBSITE_ENFORCEMENT_ACTIVE`, `ENFORCEMENT_DEGRADED`, `UNAVAILABLE_NO_ADMIN`) in `SessionStatus`.
- **Exit Gate:** `pytest tests/unit/test_api_ipc_tamper.py` and `node --test tests/unit/extension.test.mjs` pass 100%.

### Milestone 3 — Strict Monochrome UI & Focus Desktop Polish (P2)
- Remove all forbidden purple/blue colors from `extension/blocked.css` and off-palette hexes from `focusforge/ui/web/styles.css`.
- Add clear empty states, error states, and real vs. estimated analytics labels in `focusforge/ui/web/index.html` and `app.js`.
- Re-capture all 4 screenshots (`docs/screenshots/*.png`) reflecting the final strict monochrome UI.
- **Exit Gate:** Zero forbidden hex codes in CSS; `python run_focusforge.py --smoke-check` passes.

### Milestone 4 — Event-Driven Efficiency & Packaging (P3)
- Add optional `SetWinEventHook(EVENT_OBJECT_SHOW)` trigger alongside polling in `AppEnforcer` to reduce idle CPU usage on 8GB RAM.
- Verify clean install (`pip install -e .`), autostart scripts (`scripts/install_autostart.ps1`), and full regression suite (`pytest tests/unit` + `node --test`).
- Merge `feature/architecture-v2` into `master` upon user approval.
