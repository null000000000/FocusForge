# FocusForge

**Block Distractions. Build Focus.**

FocusForge is a lightweight, local-first Windows distraction-blocking application that combines **Website Whitelisting** (like Cold Turkey Blocker) and **Application Allowlisting** (like Cold Turkey Micromanager) into a single monochrome desktop app.

---

## Features

- **Focus & Distraction Monitor:** Tracks what apps/sites you used, what was stopped, your **Focus Rate %**, and **Time Saved** using:
  $$\text{Time Saved} = (\text{Blocked Apps} \times 12\text{m}) + (\text{Blocked Web} \times 5\text{m})$$
- **App Control (Allowlist):** Only whitelisted `.exe` applications (and their child processes) can run; everything else is **Minimized** or **Force Closed** while protecting critical Windows system processes.
- **Web Control (Whitelist-Only):** Enforces `*.*` blocking with `ALLOW`/`BLOCK` domain, subdomain, and URL path exceptions via the included **Brave/Chrome MV3 Extension** + Windows `hosts` file fallback.
- **Tamper-Proof Lock Modes:** Supports `NONE`, `TIMER`, and `RANDOM_TEXT` locks persisted in local SQLite (`WAL` mode) so a PC restart does not bypass an active session.

---

## Screenshots

### 1. Focus & Distraction Monitor (Overview)
![FocusForge Overview](docs/screenshots/overview.png)

### 2. Web Control
![FocusForge Web Control](docs/screenshots/web_control.png)

### 3. App Control
![FocusForge App Control](docs/screenshots/app_control.png)

### 4. Settings & Extension Guide
![FocusForge Settings](docs/screenshots/settings.png)

---

## Installation & Setup (Windows 10/11)

### 1. Clone the Repository
```powershell
git clone https://github.com/null000000000/FocusForge.git
cd FocusForge
```

### 2. Install Python Dependencies
Requires **Python 3.11+** (tested on Python 3.14):
```powershell
pip install pywebview psutil pywin32
```

### 3. Run FocusForge
```powershell
python run_focusforge.py
```

### 4. Load the Browser Extension (Brave / Chrome)
1. Open `brave://extensions` or `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** and select the `FocusForge/extension` folder

### 5. (Optional) Auto-Start Background Daemon at Logon
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_autostart.ps1
```
