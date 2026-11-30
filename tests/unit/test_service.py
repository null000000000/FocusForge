"""Unit tests for focusforge.service (AppEnforcer, HostsEnforcer, LocalApiServer, Daemon)."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from focusforge.core.models import AllowedApp
from focusforge.service.app_enforcer import AppEnforcer
from focusforge.service.daemon import FocusForgeDaemon
from focusforge.service.hosts_enforcer import HostsEnforcer, MARKER_END, MARKER_START
from focusforge.service.api_server import LocalApiServer


def test_app_enforcer_allows_children_and_protects_system(tmp_path: Path) -> None:
    minimized: list[int] = []
    killed: list[int] = []

    proc_map = {
        100: ("code.exe", 1),
        101: ("powershell.exe", 100),  # child of code.exe (allow_children=True)
        200: ("discord.exe", 1),
        300: ("explorer.exe", 1),  # protected Windows process
    }
    windows = [(1001, 100), (1002, 101), (1003, 200), (1004, 300)]

    enforcer = AppEnforcer(
        enum_windows_fn=lambda: windows,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
        kill_fn=lambda pid: killed.append(pid) or True,
        process_snapshot_fn=lambda: proc_map,
        own_pid=9999,
    )

    allowed = [
        AllowedApp(
            id=1,
            profile_id=1,
            display_name="VS Code",
            exe_name="Code.exe",
            exe_path="",
            allow_children=True,
        )
    ]

    actions = enforcer.enforce_once(allowed, mode="FORCE_CLOSE")
    by_pid = {a.pid: a.action for a in actions}
    assert by_pid[100] == "ALLOWED"
    assert by_pid[101] == "ALLOWED"
    assert by_pid[200] == "FORCE_CLOSED"
    assert by_pid[300] == "PROTECTED"
    assert killed == [200]
    assert minimized == []


def test_hosts_enforcer_isolated_backup_apply_verify_restore(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    backup = tmp_path / "hosts.bak"
    hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    enforcer = HostsEnforcer(hosts_path=hosts, backup_path=backup)
    status = enforcer.apply_blocked_domains(["youtube.com", "*.ignored.com"])
    assert status == "APPLIED"
    assert backup.exists()
    content = hosts.read_text(encoding="utf-8")
    assert MARKER_START in content
    assert "127.0.0.1 youtube.com" in content
    assert "127.0.0.1 www.youtube.com" in content
    assert MARKER_END in content
    assert enforcer.verify_integrity(["youtube.com"]) is True

    restored = enforcer.restore()
    assert restored == "INACTIVE"
    assert MARKER_START not in hosts.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in hosts.read_text(encoding="utf-8")


def test_local_api_server_serves_policy_and_heartbeat() -> None:
    heartbeats: list[dict] = []
    srv = LocalApiServer(
        policy_provider=lambda: {"session_active": True, "web_whitelist_only": True, "rules": []},
        status_provider=lambda: {"daemon_running": True},
        on_heartbeat=lambda d: heartbeats.append(d),
        port=0,
    )
    srv.start()
    try:
        base = f"http://127.0.0.1:{srv.port}"
        with urllib.request.urlopen(f"{base}/policy", timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["session_active"] is True

        req = urllib.request.Request(
            f"{base}/heartbeat",
            data=json.dumps({"browser": "brave"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            assert json.loads(resp.read().decode("utf-8"))["ok"] is True
        assert heartbeats == [{"browser": "brave"}]
    finally:
        srv.stop()


def test_daemon_tick_and_lifecycle(tmp_path: Path) -> None:
    db_path = tmp_path / "focusforge.db"
    hosts_path = tmp_path / "hosts"
    hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    daemon = FocusForgeDaemon(db_path=db_path, hosts_path=hosts_path, api_port=0, mutex_name="")
    daemon.start()
    try:
        daemon.tick()
        status = daemon._get_status_dict()
        assert status["service_running"] is True
    finally:
        daemon.stop()
