"""FocusForge pywebview monochrome desktop UI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

import webview

from focusforge.core.config import DEFAULT_API_BASE_URL, get_default_db_path
from focusforge.core.lock_manager import evaluate_unlock, prepare_session_lock
from focusforge.core.models import FocusForgeError, utc_now
from focusforge.service.daemon import FocusForgeDaemon

WEB_DIR = Path(__file__).resolve().parent / "web"
EXTENSION_DIR = Path(__file__).resolve().parents[2] / "extension"


class FocusForgeBridge:
    """Python-to-JS bridge exposed to pywebview."""

    def __init__(self, daemon: FocusForgeDaemon) -> None:
        self.daemon = daemon
        self._window: Optional[webview.Window] = None

    def attach_window(self, window: webview.Window) -> None:
        self._window = window

    def get_state(self) -> dict:
        active = self.daemon.sessions.get_active()
        status = self.daemon._get_status_dict()
        if active is None:
            return {
                "active": False,
                "remaining_seconds": 0,
                "total_seconds": 0,
                "lock_type": "NONE",
                "extension_connected": status.get("extension_connected", False),
                "hosts_status": status.get("hosts_status", "INACTIVE"),
                "api_url": DEFAULT_API_BASE_URL,
                "db_path": str(get_default_db_path()),
                "extension_path": str(EXTENSION_DIR),
            }
        from focusforge.core.models import parse_utc

        remaining = max(0, int((parse_utc(active.end_time) - utc_now()).total_seconds()))
        total = max(1, int((parse_utc(active.end_time) - parse_utc(active.start_time)).total_seconds()))
        return {
            "active": True,
            "remaining_seconds": remaining,
            "total_seconds": total,
            "lock_type": active.lock_type,
            "extension_connected": status.get("extension_connected", False),
            "hosts_status": status.get("hosts_status", "INACTIVE"),
            "api_url": DEFAULT_API_BASE_URL,
            "db_path": str(get_default_db_path()),
            "extension_path": str(EXTENSION_DIR),
        }

    def get_monitor_stats(self) -> dict:
        """Return Focus & Distraction Monitor metrics and recent events."""
        with self.daemon.db.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            rows = conn.execute(
                "SELECT event_type, target, detail, created_at FROM monitor_events ORDER BY id DESC LIMIT 20"
            ).fetchall()
            counts = conn.execute(
                "SELECT event_type, COUNT(*) as cnt FROM monitor_events GROUP BY event_type"
            ).fetchall()

        count_map = {r["event_type"]: int(r["cnt"]) for r in counts}
        blocked_apps = count_map.get("BLOCKED_APP", 0)
        blocked_web = count_map.get("BLOCKED_WEB", 0)
        allowed_events = count_map.get("ALLOWED_USE", 0)

        # Mathematical formula:
        # Time Saved (min) = (Blocked Apps * 12) + (Blocked Web * 5)
        time_saved_min = (blocked_apps * 12) + (blocked_web * 5)
        total_events = blocked_apps + blocked_web + allowed_events
        focus_rate = 100.0 if total_events == 0 else round((allowed_events / total_events) * 100, 1)

        return {
            "blocked_apps": blocked_apps,
            "blocked_web": blocked_web,
            "time_saved_minutes": time_saved_min,
            "focus_rate_pct": focus_rate,
            "formula": "Time Saved = (Blocked Apps × 12m) + (Blocked Web × 5m)",
            "recent_events": [
                {
                    "event_type": r["event_type"],
                    "target": r["target"],
                    "detail": r["detail"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ],
        }

    def get_rules_and_apps(self) -> dict:
        profile = self.daemon.profiles.get_default()
        rules = self.daemon.web_rules.list_by_profile(profile.id)
        apps = self.daemon.apps.list_by_profile(profile.id)
        return {
            "web_whitelist_only": profile.web_whitelist_only,
            "app_enforcement_mode": profile.app_enforcement_mode,
            "web_rules": [
                {"id": r.id, "pattern": r.pattern, "rule_type": r.rule_type} for r in rules
            ],
            "allowed_apps": [
                {
                    "id": a.id,
                    "display_name": a.display_name,
                    "exe_name": a.exe_name,
                    "allow_children": a.allow_children,
                }
                for a in apps
            ],
        }

    def set_app_mode(self, mode: str) -> dict:
        try:
            profile = self.daemon.profiles.get_default()
            self.daemon.profiles.update(profile.id, app_enforcement_mode=mode)
            return {"ok": True}
        except FocusForgeError as exc:
            return {"ok": False, "error": str(exc)}

    def set_web_whitelist_only(self, enabled: bool) -> dict:
        try:
            profile = self.daemon.profiles.get_default()
            self.daemon.profiles.update(profile.id, web_whitelist_only=bool(enabled))
            return {"ok": True}
        except FocusForgeError as exc:
            return {"ok": False, "error": str(exc)}

    def start_session(self, minutes: int, lock_type: str, app_mode: str) -> dict:
        try:
            profile = self.daemon.profiles.get_default()
            self.daemon.profiles.update(profile.id, app_enforcement_mode=app_mode)
            challenge = None
            if lock_type == "RANDOM_TEXT":
                from focusforge.core.lock_manager import generate_random_challenge
                challenge = generate_random_challenge()
            self.daemon.sessions.start_session(
                profile_id=profile.id,
                duration_seconds=int(minutes) * 60,
                lock_type=lock_type,
                lock_secret=challenge,
            )
            return {"ok": True, "challenge": challenge}
        except (ValueError, FocusForgeError) as exc:
            return {"ok": False, "error": str(exc)}

    def stop_session(self, candidate_secret: str = "") -> dict:
        active = self.daemon.sessions.get_active()
        if active is None:
            return {"ok": True}
        decision = evaluate_unlock(active, candidate_secret=candidate_secret or None)
        if not decision.allowed:
            return {"ok": False, "error": decision.reason}
        self.daemon.sessions.unlock_session(active.id)
        self.daemon.hosts_enforcer.restore()
        return {"ok": True}

    def add_web_rule(self, pattern: str, rule_type: str) -> dict:
        try:
            profile = self.daemon.profiles.get_default()
            self.daemon.web_rules.add(profile.id, pattern, rule_type)
            return {"ok": True}
        except FocusForgeError as exc:
            return {"ok": False, "error": str(exc)}

    def delete_web_rule(self, rule_id: int) -> dict:
        try:
            self.daemon.web_rules.remove(int(rule_id))
            return {"ok": True}
        except FocusForgeError as exc:
            return {"ok": False, "error": str(exc)}

    def browse_and_add_app(self) -> dict:
        if self._window is None:
            return {"ok": False, "error": "Window not ready"}
        result = self._window.create_file_dialog(
            webview.OPEN_DIALOG,
            allow_multiple=False,
            file_types=("Executables (*.exe)", "All files (*.*)"),
        )
        if not result:
            return {"ok": False, "cancelled": True}
        path = result[0]
        exe_name = os.path.basename(path)
        display_name = os.path.splitext(exe_name)[0]
        try:
            profile = self.daemon.profiles.get_default()
            self.daemon.apps.add(profile.id, display_name, exe_name, path, allow_children=True)
            return {"ok": True}
        except FocusForgeError as exc:
            return {"ok": False, "error": str(exc)}

    def launch_allowed_app(self, app_id: int) -> dict:
        """Resolve app_id strictly from AllowedAppRepository and launch with shell=False."""
        import subprocess

        try:
            app = self.daemon.apps.get_by_id(int(app_id))
            if app is None:
                return {"ok": False, "error": "Unauthorized application"}
            target = Path(app.exe_path) if app.exe_path else None
            if target is None or not target.is_file():
                return {"ok": False, "error": "Executable path not found or invalid"}
            subprocess.Popen([str(target)], shell=False)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def toggle_focus_desktop(self, enable: bool) -> dict:
        if self._window is None:
            return {"ok": False, "error": "Window not ready"}
        try:
            from focusforge.service.desktop_restorer import DesktopRestorationManager

            restorer = DesktopRestorationManager()
            if enable:
                restorer.activate_focus_shell()
            else:
                restorer.restore()
            self._window.toggle_fullscreen()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def delete_app(self, app_id: int) -> dict:
        try:
            self.daemon.apps.remove(int(app_id))
            return {"ok": True}
        except FocusForgeError as exc:
            return {"ok": False, "error": str(exc)}


FocusForgeApp = FocusForgeBridge


def _ensure_independent_daemon(pipe_name: str | None = None) -> None:
    """Connect to existing FocusForgeDaemon via IPC, or spawn start_service.pyw detached."""
    import subprocess
    import sys
    import time
    from focusforge.service.ipc import IPCClient, IPCError

    client = IPCClient(pipe_name=pipe_name) if pipe_name else IPCClient()
    try:
        client.request("get_status", {})
        return
    except IPCError:
        pass

    service_script = Path(__file__).resolve().parents[2] / "start_service.pyw"
    python_exe = sys.executable
    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
    )
    subprocess.Popen(
        [python_exe, str(service_script)],
        cwd=str(service_script.parent),
        creationflags=creationflags,
        close_fds=True,
    )
    for _ in range(20):
        time.sleep(0.25)
        try:
            client.request("get_status", {})
            return
        except IPCError:
            continue


def launch_ui(smoke_check: bool = False) -> None:
    """Launch FocusForge pywebview UI connected to the independent Daemon."""
    if smoke_check:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            daemon = FocusForgeDaemon(
                db_path=Path(td) / "smoke.db",
                hosts_path=Path(td) / "hosts",
                api_port=0,
                mutex_name="",
            )
            daemon.start()
            try:
                bridge = FocusForgeBridge(daemon)
                bridge.get_state()
                bridge.get_rules_and_apps()
            finally:
                daemon.stop()
        return

    _ensure_independent_daemon()
    daemon = FocusForgeDaemon(db_path=get_default_db_path(), mutex_name="")
    bridge = FocusForgeBridge(daemon)

    index_url = (WEB_DIR / "index.html").as_uri()
    window = webview.create_window(
        title="FocusForge — Block Distractions. Build Focus.",
        url=index_url,
        js_api=bridge,
        width=980,
        height=660,
        min_size=(840, 560),
        background_color="#080A10",
    )
    bridge.attach_window(window)
    # Closing the UI must NOT stop the background daemon or active focus session
    webview.start(debug=False)
