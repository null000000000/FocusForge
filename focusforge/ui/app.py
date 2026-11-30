"""FocusForge pywebview monochrome desktop UI (strictly IPC-backed)."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

import webview

from focusforge.core.config import DEFAULT_API_BASE_URL, get_default_db_path
from focusforge.service.ipc import IPCClient, IPCError

WEB_DIR = Path(__file__).resolve().parent / "web"
EXTENSION_DIR = Path(__file__).resolve().parents[2] / "extension"


class FocusForgeBridge:
    """Python-to-JS bridge exposed to pywebview; routes all state/mutations via IPCClient."""

    def __init__(self, ipc_client: Optional[IPCClient] = None) -> None:
        self.ipc = ipc_client or IPCClient()
        self._window: Optional[webview.Window] = None

    def attach_window(self, window: webview.Window) -> None:
        self._window = window

    def _call(self, cmd: str, **kwargs: object) -> dict:
        return self.ipc.request({"cmd": cmd, **kwargs})

    def get_state(self) -> dict:
        try:
            st = self._call("get_status")
        except IPCError as exc:
            return {
                "active": False,
                "remaining_seconds": 0,
                "total_seconds": 0,
                "lock_type": "NONE",
                "extension_connected": False,
                "hosts_status": "UNAVAILABLE",
                "api_url": DEFAULT_API_BASE_URL,
                "db_path": str(get_default_db_path()),
                "extension_path": str(EXTENSION_DIR),
                "error": str(exc),
            }
        return {
            "active": bool(st.get("session_active", False)),
            "remaining_seconds": int(st.get("remaining_seconds", 0)),
            "total_seconds": int(st.get("remaining_seconds", 0)),
            "lock_type": st.get("lock_type", "NONE"),
            "extension_connected": bool(st.get("extension_connected", False)),
            "hosts_status": st.get("hosts_status", "INACTIVE"),
            "api_url": DEFAULT_API_BASE_URL,
            "db_path": str(get_default_db_path()),
            "extension_path": str(EXTENSION_DIR),
        }

    def get_monitor_stats(self) -> dict:
        """Return Focus & Distraction Monitor metrics via IPC (or safe empty fallback)."""
        try:
            res = self.ipc.request("get_monitor_stats", {})
            if isinstance(res, dict) and "blocked_apps" in res:
                return res
        except IPCError:
            pass
        return {
            "blocked_apps": 0,
            "blocked_web": 0,
            "time_saved_minutes": 0,
            "focus_rate_pct": 100.0,
            "formula": "Estimated Time Saved = (Blocked Apps × 12m) + (Blocked Web × 5m)",
            "recent_events": [],
        }

    def get_rules_and_apps(self) -> dict:
        try:
            pol = self.ipc.request("get_policy", {})
            apps_res = self.ipc.request("list_allowed_apps", {})
            return {
                "web_whitelist_only": bool(pol.get("web_whitelist_only", True)),
                "app_enforcement_mode": pol.get("app_enforcement_mode", "MINIMIZE"),
                "web_rules": pol.get("web_rules", []),
                "allowed_apps": apps_res.get("apps", []),
            }
        except IPCError as exc:
            return {
                "web_whitelist_only": True,
                "app_enforcement_mode": "MINIMIZE",
                "web_rules": [],
                "allowed_apps": [],
                "error": str(exc),
            }

    def set_app_mode(self, mode: str) -> dict:
        try:
            self.ipc.request("update_profile", {"app_enforcement_mode": mode})
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}

    def set_web_whitelist_only(self, enabled: bool) -> dict:
        try:
            self.ipc.request("update_profile", {"web_whitelist_only": bool(enabled)})
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}

    def start_session(self, minutes: int, lock_type: str, app_mode: str) -> dict:
        try:
            self.ipc.request("update_profile", {"app_enforcement_mode": app_mode})
            res = self.ipc.request(
                "start_session",
                {"duration_seconds": int(minutes) * 60, "lock_type": lock_type},
            )
            return {"ok": True, "challenge": res.get("plaintext_challenge")}
        except (ValueError, IPCError) as exc:
            return {"ok": False, "error": str(exc)}

    def stop_session(self, candidate_secret: str = "") -> dict:
        try:
            self.ipc.request("unlock_session", {"candidate_secret": candidate_secret or None})
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}

    def add_web_rule(self, pattern: str, rule_type: str) -> dict:
        try:
            self.ipc.request("add_web_rule", {"pattern": pattern, "rule_type": rule_type})
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}

    def delete_web_rule(self, rule_id: int) -> dict:
        try:
            self.ipc.request("remove_web_rule", {"rule_id": int(rule_id)})
            return {"ok": True}
        except IPCError as exc:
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
            self.ipc.request(
                "add_app",
                {
                    "display_name": display_name,
                    "exe_name": exe_name,
                    "exe_path": path,
                    "allow_children": True,
                },
            )
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}

    def launch_allowed_app(self, app_id: int) -> dict:
        try:
            self.ipc.request("launch_allowed_app", {"app_id": int(app_id)})
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}

    def toggle_focus_desktop(self, enable: bool) -> dict:
        if self._window is None:
            return {"ok": False, "error": "Window not ready"}
        try:
            self._window.toggle_fullscreen()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def delete_app(self, app_id: int) -> dict:
        try:
            self.ipc.request("remove_app", {"app_id": int(app_id)})
            return {"ok": True}
        except IPCError as exc:
            return {"ok": False, "error": str(exc)}


FocusForgeApp = FocusForgeBridge


def _ensure_independent_daemon(pipe_name: str | None = None) -> None:
    """Connect to existing FocusForgeDaemon via IPC, or spawn start_service.pyw detached."""
    client = IPCClient(pipe_name=pipe_name) if pipe_name else IPCClient()
    try:
        client.request({"cmd": "get_status"})
        return
    except IPCError:
        pass

    service_script = Path(__file__).resolve().parents[2] / "start_service.pyw"
    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
    )
    subprocess.Popen(
        [sys.executable, str(service_script)],
        cwd=str(service_script.parent),
        creationflags=creationflags,
        close_fds=True,
    )
    for _ in range(20):
        time.sleep(0.25)
        try:
            client.request({"cmd": "get_status"})
            return
        except IPCError:
            continue


def launch_ui(smoke_check: bool = False) -> None:
    """Launch FocusForge pywebview UI connected strictly via Named Pipe IPC."""
    if smoke_check:
        import tempfile
        from focusforge.service.daemon import FocusForgeDaemon

        with tempfile.TemporaryDirectory() as td:
            daemon = FocusForgeDaemon(
                db_path=Path(td) / "smoke.db",
                hosts_path=Path(td) / "hosts",
                api_port=0,
                mutex_name="",
            )
            daemon.start()
            try:
                bridge = FocusForgeBridge(IPCClient(pipe_name=daemon.pipe_name))
                bridge.get_state()
                bridge.get_rules_and_apps()
            finally:
                daemon.stop()
        return

    _ensure_independent_daemon()
    bridge = FocusForgeBridge(IPCClient())
    index_url = (WEB_DIR / "index.html").as_uri()
    window = webview.create_window(
        title="FocusForge — Block Distractions. Build Focus.",
        url=index_url,
        js_api=bridge,
        width=980,
        height=660,
        min_size=(840, 560),
        background_color="#000000",
    )
    bridge.attach_window(window)
    # Closing the UI must NOT stop the background daemon or active focus session
    webview.start(debug=False)
