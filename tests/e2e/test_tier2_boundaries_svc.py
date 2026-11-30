"""Tier 2 E2E Boundary & Corner-Case Tests: F5..F11 (42 tests)."""

from __future__ import annotations

import inspect
import json
import os
import re
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.e2e.conftest import (
    PROJECT_ROOT,
    call_first_method,
    call_with_signature,
    create_app_enforcer,
    create_hosts_enforcer,
    evaluate_url_adapter,
    get_repos_adapter,
    http_request_json,
    init_db_adapter,
    lock_manager_adapter,
    open_sqlite_conn,
    repo_add_web_rule,
    repo_create_session,
    repo_get_default_profile,
    require_module,
    run_node_matcher_batch,
    run_node_script,
    send_ipc_command,
    spawn_isolated_daemon,
    start_api_server_adapter,
    start_ipc_server_adapter,
    stop_server_adapter,
)

pytestmark = pytest.mark.tier2


def _run_enforcer_with_providers(
    allowed_apps: list[dict[str, Any]],
    windows: list[dict[str, Any]],
    processes: dict[int, dict[str, Any]],
    mode: str = "FORCE_CLOSE",
    self_pids: set[int] | None = None,
    uwp_child_map: dict[int, int] | None = None,
) -> dict[str, list[int]]:
    minimized: list[int] = []
    killed: list[int] = []

    def _get_windows() -> list[dict[str, Any]]:
        return list(windows)

    def _get_proc(pid: int) -> dict[str, Any] | None:
        val = processes.get(pid)
        if isinstance(val, BaseException):
            raise val
        return val

    def _resolve_uwp_child(hwnd: int, host_pid: int) -> int:
        if uwp_child_map and hwnd in uwp_child_map:
            return uwp_child_map[hwnd]
        return host_pid

    enforcer = create_app_enforcer(
        allowed_apps=allowed_apps,
        app_enforcement_mode=mode,
        window_enumerator=_get_windows,
        process_lookup=_get_proc,
        process_map=processes,
        uwp_child_resolver=_resolve_uwp_child,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
        kill_fn=lambda pid: killed.append(pid) or True,
        self_pids=self_pids or set(),
    )
    for m_name in ("enforce_once", "enforce_cycle", "run_once", "step", "enforce"):
        fn = getattr(enforcer, m_name, None)
        if callable(fn):
            call_with_signature(
                fn,
                allowed_apps=allowed_apps,
                app_enforcement_mode=mode,
                windows=windows,
                processes=processes,
                process_map=processes,
                uwp_child_resolver=_resolve_uwp_child,
                minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
                kill_fn=lambda pid: killed.append(pid) or True,
            )
            return {"minimized": minimized, "killed": killed}
    raise AssertionError("AppEnforcer lacks enforce_once/enforce")


# ---------------------------------------------------------------------------
# F5: AppEnforcer Boundaries (T2-F5-01 .. T2-F5-06)
# ---------------------------------------------------------------------------


def test_t2_f5_01_explorer_allow_children_false_prevents_transitive_allow() -> None:
    allowed = [{"exe_name": "explorer.exe", "exe_path": "", "allow_children": False}]
    windows = [{"hwnd": 501, "pid": 20, "title": "Discord", "visible": True, "minimized": False}]
    procs = {
        10: {"pid": 10, "ppid": 1, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 1.0},
        20: {"pid": 20, "ppid": 10, "name": "discord.exe", "exe": r"C:\Users\u\discord.exe", "create_time": 2.0},
    }
    actions = _run_enforcer_with_providers(allowed, windows, procs, mode="MINIMIZE")
    assert 501 in actions["minimized"]


def test_t2_f5_02_cyclic_process_tree_terminates_without_infinite_loop() -> None:
    allowed = [{"exe_name": "Code.exe", "exe_path": "", "allow_children": True}]
    windows = [
        {"hwnd": 502, "pid": 100, "title": "CycleA", "visible": True, "minimized": False},
        {"hwnd": 503, "pid": 200, "title": "SelfParent", "visible": True, "minimized": False},
    ]
    procs = {
        100: {"pid": 100, "ppid": 101, "name": "evil_a.exe", "exe": r"C:\Temp\a.exe", "create_time": 1.0},
        101: {"pid": 101, "ppid": 100, "name": "evil_b.exe", "exe": r"C:\Temp\b.exe", "create_time": 1.0},
        200: {"pid": 200, "ppid": 200, "name": "self.exe", "exe": r"C:\Temp\self.exe", "create_time": 1.0},
    }
    actions = _run_enforcer_with_providers(allowed, windows, procs, mode="FORCE_CLOSE")
    assert {100, 200}.issubset(set(actions["killed"]))


def test_t2_f5_03_deep_process_tree_15_levels() -> None:
    allowed = [{"exe_name": "Code.exe", "exe_path": "", "allow_children": True}]
    procs: dict[int, dict[str, Any]] = {
        1000: {"pid": 1000, "ppid": 1, "name": "Code.exe", "exe": r"C:\Apps\Code.exe", "create_time": 1.0}
    }
    for depth in range(1, 16):
        pid = 1000 + depth
        procs[pid] = {
            "pid": pid,
            "ppid": pid - 1,
            "name": "python.exe" if depth == 15 else "cmd.exe",
            "exe": r"C:\Tools\proc.exe",
            "create_time": float(depth),
        }
    windows = [{"hwnd": 504, "pid": 1015, "title": "DeepChild", "visible": True, "minimized": False}]
    actions = _run_enforcer_with_providers(allowed, windows, procs, mode="FORCE_CLOSE")
    assert actions["killed"] == []


def test_t2_f5_04_uwp_applicationframehost_child_corewindow_resolution() -> None:
    allowed = [{"exe_name": "Obsidian.exe", "exe_path": "", "allow_children": True}]
    windows = [
        {
            "hwnd": 601,
            "pid": 50,
            "child_pid": 51,
            "title": "Calculator",
            "visible": True,
            "minimized": False,
        },
        {
            "hwnd": 602,
            "pid": 50,
            "child_pid": 52,
            "title": "Obsidian UWP",
            "visible": True,
            "minimized": False,
        },
    ]
    procs = {
        50: {"pid": 50, "ppid": 1, "name": "ApplicationFrameHost.exe", "exe": r"C:\Windows\System32\ApplicationFrameHost.exe", "create_time": 1.0},
        51: {"pid": 51, "ppid": 50, "name": "CalculatorApp.exe", "exe": r"C:\WindowsApps\CalculatorApp.exe", "create_time": 2.0},
        52: {"pid": 52, "ppid": 50, "name": "Obsidian.exe", "exe": r"C:\Apps\Obsidian.exe", "create_time": 3.0},
    }
    actions = _run_enforcer_with_providers(
        allowed,
        windows,
        procs,
        mode="FORCE_CLOSE",
        uwp_child_map={601: 51, 602: 52},
    )
    assert 50 not in actions["killed"], "ApplicationFrameHost.exe must NEVER be killed"
    assert 52 not in actions["killed"]
    assert 51 in actions["killed"]


def test_t2_f5_05_critical_windows_and_self_pids_auto_protected() -> None:
    critical = [
        "csrss.exe",
        "lsass.exe",
        "dwm.exe",
        "svchost.exe",
        "explorer.exe",
        "services.exe",
        "winlogon.exe",
        "conhost.exe",
    ]
    procs: dict[int, dict[str, Any]] = {}
    windows: list[dict[str, Any]] = []
    for idx, name in enumerate(critical, start=700):
        procs[idx] = {"pid": idx, "ppid": 4, "name": name, "exe": rf"C:\Windows\System32\{name}", "create_time": 1.0}
        windows.append({"hwnd": 7000 + idx, "pid": idx, "title": name, "visible": True, "minimized": False})

    self_pid = os.getpid()
    procs[self_pid] = {"pid": self_pid, "ppid": 4, "name": "python.exe", "exe": sys.executable, "create_time": 1.0}
    windows.append({"hwnd": 7999, "pid": self_pid, "title": "FocusForgeSelf", "visible": True, "minimized": False})

    actions = _run_enforcer_with_providers([], windows, procs, mode="FORCE_CLOSE", self_pids={self_pid})
    assert actions["killed"] == []


def test_t2_f5_06_stale_pid_and_nosuchprocess_race_handled_gracefully() -> None:
    import psutil

    allowed = [{"exe_name": "Code.exe", "exe_path": "", "allow_children": True}]
    windows = [
        {"hwnd": 801, "pid": 8888, "title": "Vanished", "visible": True, "minimized": False},
        {"hwnd": 802, "pid": 8889, "title": "Denied", "visible": True, "minimized": False},
    ]
    procs: dict[int, Any] = {
        8888: psutil.NoSuchProcess(8888),
        8889: psutil.AccessDenied(8889),
    }
    actions = _run_enforcer_with_providers(allowed, windows, procs, mode="FORCE_CLOSE")
    assert isinstance(actions, dict)


# ---------------------------------------------------------------------------
# F6: HostsEnforcer Boundaries (T2-F6-01 .. T2-F6-06)
# ---------------------------------------------------------------------------


def test_t2_f6_01_readonly_hosts_returns_unavailable_no_admin_across_ops(
    isolated_env: Any, readonly_hosts_factory: Any
) -> None:
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    with readonly_hosts_factory(isolated_env.hosts_path):
        for fn in (
            lambda: call_first_method(enforcer, ("apply", "apply_rules"), rules=[{"pattern": "youtube.com", "rule_type": "BLOCK"}]),
            lambda: call_first_method(enforcer, ("verify_and_restore", "verify_integrity"), rules=[{"pattern": "youtube.com", "rule_type": "BLOCK"}]),
            lambda: call_first_method(enforcer, ("remove", "cleanup")),
        ):
            res = fn()
            status = res if isinstance(res, str) else getattr(res, "status", None) or (res.get("status") if isinstance(res, dict) else getattr(enforcer, "status", None))
            assert status == "UNAVAILABLE_NO_ADMIN"


def test_t2_f6_02_tamper_commented_or_redirected_hosts_restored(isolated_env: Any) -> None:
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    rules = [{"pattern": "youtube.com", "rule_type": "BLOCK"}]
    call_first_method(enforcer, ("apply", "apply_rules"), rules=rules)

    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n#127.0.0.1 youtube.com # FocusForge-Managed\n", encoding="utf-8")
    call_first_method(enforcer, ("verify_and_restore", "restore_if_tampered", "verify_integrity"), rules=rules)
    lines = [
        ln.strip()
        for ln in isolated_env.hosts_path.read_text(encoding="utf-8").splitlines()
        if not ln.strip().startswith("#") and "youtube.com" in ln
    ]
    assert any(ln.startswith("127.0.0.1") and "youtube.com" in ln for ln in lines)


def test_t2_f6_03_missing_hosts_or_backup_handled_gracefully(isolated_env: Any) -> None:
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    isolated_env.hosts_path.unlink()
    bak = isolated_env.tmp_path / "hosts.focusforge.bak"
    if bak.exists():
        bak.unlink()
    call_first_method(enforcer, ("remove", "cleanup", "restore_backup"))


def test_t2_f6_04_missing_trailing_newline_and_crlf_line_endings(isolated_env: Any) -> None:
    isolated_env.hosts_path.write_bytes(b"127.0.0.1 localhost\r\n::1 localhost")  # NO trailing newline
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    call_first_method(enforcer, ("apply", "apply_rules"), rules=[{"pattern": "youtube.com", "rule_type": "BLOCK"}])

    lines = isolated_env.hosts_path.read_text(encoding="utf-8").splitlines()
    assert "::1 localhost" in lines, f"Managed block concatenated onto previous line: {lines}"
    assert any("127.0.0.1" in ln and "youtube.com" in ln for ln in lines)


def test_t2_f6_05_wildcard_and_path_patterns_filtered_out_of_hosts(isolated_env: Any) -> None:
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    call_first_method(
        enforcer,
        ("apply", "apply_rules"),
        rules=[
            {"pattern": "*.*", "rule_type": "BLOCK"},
            {"pattern": "*.reddit.com", "rule_type": "BLOCK"},
            {"pattern": "github.com/trending", "rule_type": "BLOCK"},
            {"pattern": "invalid host!", "rule_type": "BLOCK"},
            {"pattern": "youtube.com", "rule_type": "BLOCK"},
        ],
    )
    content = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "youtube.com" in content
    assert "*.*" not in content
    assert "github.com/trending" not in content
    assert "invalid host!" not in content


def test_t2_f6_06_backup_not_overwritten_when_managed_lines_already_present(isolated_env: Any) -> None:
    baseline = "127.0.0.1 localhost\n# original\n"
    isolated_env.hosts_path.write_text(baseline, encoding="utf-8")
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    call_first_method(enforcer, ("apply", "apply_rules"), rules=[{"pattern": "youtube.com", "rule_type": "BLOCK"}])

    bak = isolated_env.tmp_path / "hosts.focusforge.bak"
    assert bak.read_text(encoding="utf-8") == baseline

    # New instance re-applying when managed lines are already in hosts
    enforcer2 = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    call_first_method(enforcer2, ("apply", "apply_rules"), rules=[{"pattern": "reddit.com", "rule_type": "BLOCK"}])
    assert "# FocusForge-Managed" not in bak.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# F7: LocalApiServer & Named Pipe IPC Boundaries (T2-F7-01 .. T2-F7-06)
# ---------------------------------------------------------------------------


def test_t2_f7_01_invalid_ipc_json_and_unknown_cmd_keeps_server_alive(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        for bad in ("{bad json", "{}", {"cmd": "drop_database"}):
            resp = send_ipc_command(isolated_env.pipe_name, bad)
            assert resp["ok"] is False
            assert resp.get("error")

        healthy = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_status"})
        assert healthy["ok"] is True
    finally:
        stop_server_adapter(ipc_srv)


def test_t2_f7_02_nonexistent_app_or_rule_id_via_ipc(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        r1 = send_ipc_command(isolated_env.pipe_name, {"cmd": "remove_allowed_app", "app_id": 99999})
        r2 = send_ipc_command(isolated_env.pipe_name, {"cmd": "remove_web_rule", "rule_id": 99999})
        assert r1["ok"] is False
        assert r2["ok"] is False
    finally:
        stop_server_adapter(ipc_srv)


def test_t2_f7_03_locked_session_weakening_rejected_and_strengthening_allowed(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    api_srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        assert send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "update_profile", "app_enforcement_mode": "FORCE_CLOSE", "web_whitelist_only": True},
        )["ok"] is True
        assert send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "add_web_rule", "pattern": "reddit.com", "rule_type": "BLOCK"},
        )["ok"] is True
        prof = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
        block_id = next(r["id"] for r in prof["web_rules"] if r["pattern"] == "reddit.com")

        assert send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "start_session", "duration_seconds": 1800, "lock_type": "TIMER"},
        )["ok"] is True

        for cmd in (
            {"cmd": "update_profile", "app_enforcement_mode": "FORCE_CLOSE", "web_whitelist_only": False},
            {"cmd": "update_profile", "app_enforcement_mode": "MINIMIZE", "web_whitelist_only": True},
            {"cmd": "add_allowed_app", "display_name": "Steam", "exe_name": "steam.exe", "exe_path": "", "allow_children": False},
            {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "ALLOW"},
            {"cmd": "remove_web_rule", "rule_id": block_id},
        ):
            assert send_ipc_command(isolated_env.pipe_name, cmd)["ok"] is False

        # Strengthening BLOCK addition should succeed (or at worst not weaken)
        send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "add_web_rule", "pattern": "twitch.tv", "rule_type": "BLOCK"},
        )
        _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
        assert policy["web_whitelist_only"] is True
        assert policy["app_enforcement_mode"] == "FORCE_CLOSE"
        assert any(r["pattern"] == "reddit.com" and r["rule_type"] == "BLOCK" for r in policy["web_rules"])
        assert not any(r["pattern"] == "youtube.com" and r["rule_type"] == "ALLOW" for r in policy["web_rules"])
    finally:
        stop_server_adapter(ipc_srv)
        stop_server_adapter(api_srv)


def test_t2_f7_04_http_mutation_attempts_rejected(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        for method, route in (
            ("POST", "/unlock"),
            ("POST", "/policy"),
            ("DELETE", "/policy"),
            ("POST", "/start"),
        ):
            code, _, _ = http_request_json(isolated_env.port, method, route, {})
            assert code in (404, 405), f"Expected 404/405 for {method} {route}, got {code}"
    finally:
        stop_server_adapter(srv)


def test_t2_f7_05_malformed_heartbeat_payload_returns_400_without_crash(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        code1, _, _ = http_request_json(isolated_env.port, "POST", "/heartbeat", "{not json")
        assert code1 in (400, 422)

        code2, _, _ = http_request_json(isolated_env.port, "POST", "/heartbeat", {})
        assert code2 in (200, 400, 422)  # if strict validation 400/422; must not 500

        code3, _, _ = http_request_json(isolated_env.port, "GET", "/status")
        assert code3 == 200
    finally:
        stop_server_adapter(srv)


def test_t2_f7_06_ipc_unlock_wrong_secret_and_premature_timer(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        assert send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"},
        )["ok"] is True
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": ""})["ok"] is False
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "get_status"})["data"]["session_active"] is True
    finally:
        stop_server_adapter(ipc_srv)


# ---------------------------------------------------------------------------
# F8: Tamper Protection & Daemon Loop Boundaries (T2-F8-01 .. T2-F8-06)
# ---------------------------------------------------------------------------


def test_t2_f8_01_stale_extension_heartbeat_triggers_tamper_warning(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150, heartbeat_timeout_s=0.6)
    models = require_module("focusforge.core.models")
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
    )["ok"] is True

    # Send one heartbeat, then wait past 0.6s timeout
    http_request_json(
        isolated_env.port,
        "POST",
        "/heartbeat",
        {"extension_id": "e1", "version": "0.1.0", "browser": "Brave", "timestamp_utc": models.format_utc(models.utc_now())},
    )
    deadline = time.monotonic() + 3.0
    warned = False
    while time.monotonic() < deadline:
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        if st["extension_connected"] is False and len(st["tamper_warnings"]) > 0:
            warned = True
            break
        time.sleep(0.15)
    assert warned is True


def test_t2_f8_02_future_timestamp_heartbeat_uses_server_clock_for_staleness(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150, heartbeat_timeout_s=0.6)
    models = require_module("focusforge.core.models")
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
    )["ok"] is True

    future_ts = models.format_utc(models.utc_now() + timedelta(hours=1))
    http_request_json(
        isolated_env.port,
        "POST",
        "/heartbeat",
        {"extension_id": "e1", "version": "0.1.0", "browser": "Brave", "timestamp_utc": future_ts},
    )

    deadline = time.monotonic() + 3.0
    went_stale = False
    while time.monotonic() < deadline:
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        if st["extension_connected"] is False:
            went_stale = True
            break
        time.sleep(0.15)
    assert went_stale is True


def test_t2_f8_03_repeated_hosts_tamper_restored_multiple_times(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=120)
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"},
    )["ok"] is True
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"},
    )["ok"] is True

    for _ in range(2):
        time.sleep(0.35)
        isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
        deadline = time.monotonic() + 3.0
        healed = False
        while time.monotonic() < deadline:
            if "youtube.com" in isolated_env.hosts_path.read_text(encoding="utf-8"):
                healed = True
                break
            time.sleep(0.1)
        assert healed is True


def test_t2_f8_04_restart_recovery_preserves_random_text_secret_hash(
    isolated_env: Any, managed_processes: Any
) -> None:
    d1 = spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "RANDOM_TEXT", "lock_secret": "Forge-Key-42"},
    )
    assert started["ok"] is True

    d1.terminate()
    d1.wait(timeout=5.0)

    # Restart daemon on same DB with a fresh port/pipe (simulating reboot)
    isolated_env.pipe_name = isolated_env.pipe_name + "_r2"
    d2 = spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert d2.poll() is None

    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": "wrong"})["ok"] is False
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": "Forge-Key-42"})["ok"] is True


def test_t2_f8_05_restart_recovery_expired_session_cleans_leftover_hosts(
    isolated_env: Any, managed_processes: Any
) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])
    now = models.utc_now()
    sess = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now - timedelta(hours=1)),
        models.format_utc(now - timedelta(seconds=30)),
        "TIMER",
        "",
        "ACTIVE",
    )
    isolated_env.hosts_path.write_text(
        "127.0.0.1 localhost\n127.0.0.1 youtube.com # FocusForge-Managed\n",
        encoding="utf-8",
    )

    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    time.sleep(0.5)
    _, _, st = http_request_json(isolated_env.port, "GET", "/status")
    assert st["session_active"] is False
    assert "# FocusForge-Managed" not in isolated_env.hosts_path.read_text(encoding="utf-8")

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    row = conn.execute("SELECT status FROM FOCUS_SESSIONS WHERE id=?;", (sess.id,)).fetchone()
    assert row["status"] == "COMPLETED"


def test_t2_f8_06_graceful_daemon_shutdown_preserves_active_db_row(
    isolated_env: Any, managed_processes: Any
) -> None:
    d1 = spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"},
    )
    assert started["ok"] is True
    sid = started["data"]["session_id"]

    d1.terminate()
    d1.wait(timeout=5.0)

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    row = conn.execute("SELECT status FROM FOCUS_SESSIONS WHERE id=?;", (sid,)).fetchone()
    assert row is not None and row["status"] == "ACTIVE"


# ---------------------------------------------------------------------------
# F9: Service Registration Scripts Boundaries (T2-F9-01 .. T2-F9-06)
# ---------------------------------------------------------------------------


def test_t2_f9_01_unregister_service_idempotent_error_handling() -> None:
    text = (PROJECT_ROOT / "scripts" / "unregister_service.ps1").read_text(encoding="utf-8")
    assert "SilentlyContinue" in text or "Get-ScheduledTask" in text


def test_t2_f9_02_register_service_elevated_uses_highest_onlogon_not_session0() -> None:
    text = (PROJECT_ROOT / "scripts" / "register_service.ps1").read_text(encoding="utf-8")
    assert "HIGHEST" in text.upper()
    assert "ONLOGON" in text.upper()
    assert "sc.exe create" not in text.lower()


def test_t2_f9_03_scripts_quote_paths_with_spaces_and_parentheses() -> None:
    for name in ("start_daemon.ps1", "start_ui.ps1", "register_service.ps1", "unregister_service.ps1"):
        text = (PROJECT_ROOT / "scripts" / name).read_text(encoding="utf-8")
        if "$PSScriptRoot" in text:
            assert '"$PSScriptRoot' in text or "'$PSScriptRoot" in text or "Join-Path" in text


def test_t2_f9_04_start_daemon_double_launch_safety() -> None:
    text = (PROJECT_ROOT / "scripts" / "start_daemon.ps1").read_text(encoding="utf-8")
    assert ("Get-CimInstance" in text) or ("Get-Process" in text) or ("Test-Path" in text) or ("48921" in text)


def test_t2_f9_05_start_daemon_pythonw_discovery_and_missing_check() -> None:
    text = (PROJECT_ROOT / "scripts" / "start_daemon.ps1").read_text(encoding="utf-8")
    assert "pythonw" in text.lower()
    assert ("Get-Command" in text) or ("Test-Path" in text)


def test_t2_f9_06_no_machine_wide_execution_policy_mutation() -> None:
    for name in ("start_daemon.ps1", "start_ui.ps1", "register_service.ps1", "unregister_service.ps1"):
        text = (PROJECT_ROOT / "scripts" / name).read_text(encoding="utf-8")
        assert "Set-ExecutionPolicy" not in text


# ---------------------------------------------------------------------------
# F10: Chromium MV3 Extension Boundaries (T2-F10-01 .. T2-F10-06)
# ---------------------------------------------------------------------------


def _run_bg_offline_cache_probe(end_time_iso: str) -> dict[str, Any]:
    bg_path = PROJECT_ROOT / "extension" / "background.js"
    harness = r"""
const bg = require(process.argv[1]);
const endIso = process.argv[2];

const cachedPolicy = {
  schema_version: 1,
  session_active: true,
  session_end_time_utc: endIso,
  web_whitelist_only: true,
  web_rules: [{ id: 1, pattern: 'github.com', rule_type: 'ALLOW' }],
};

const storageData = {
  [bg.STORAGE_KEYS.POLICY]: cachedPolicy,
  [bg.STORAGE_KEYS.LAST_SYNC_MS]: Date.now() - 10000,
};
const redirected = [];
let navListener = null;

const chromeApi = {
  runtime: {
    id: 'testext',
    getURL: (p) => `chrome-extension://testext/${p.replace(/^\/+/, '')}`,
    getManifest: () => ({ version: '0.1.0' }),
    onInstalled: { addListener: () => {} },
    onStartup: { addListener: () => {} },
  },
  alarms: {
    get: async () => null,
    create: () => {},
    onAlarm: { addListener: () => {} },
  },
  storage: {
    local: {
      get: async (keys) => {
        if (typeof keys === 'string') return { [keys]: storageData[keys] };
        if (Array.isArray(keys)) {
          const out = {};
          for (const k of keys) out[k] = storageData[k];
          return out;
        }
        return Object.assign({}, storageData);
      },
      set: async (obj) => { Object.assign(storageData, obj); },
    },
  },
  webNavigation: {
    onBeforeNavigate: { addListener: (cb) => { navListener = cb; } },
  },
  tabs: {
    onUpdated: { addListener: () => {} },
    query: async () => [],
    update: async (tabId, opts) => { redirected.push({ tabId, url: opts.url }); },
  },
};

const fetchFn = async () => { throw new Error('ECONNREFUSED'); };

(async () => {
  const controller = bg.createExtensionController({ chromeApi, fetchFn });
  const listenerProbe = bg.createExtensionController({ chromeApi, fetchFn });
  try {
    await controller.handleNavigation(42, 'https://reddit.com/r/all', 0);
    await controller.handleNavigation(43, 'https://github.com/org/repo', 0);
    listenerProbe.registerListeners({ enableInterval: false });
    process.stdout.write(JSON.stringify({
      hasNav: typeof navListener === 'function',
      storageKey: bg.STORAGE_KEYS.POLICY,
      redirected,
    }));
  } finally {
    controller.stopPolling();
    listenerProbe.stopPolling();
  }
})();
"""
    proc = run_node_script(harness, args=[str(bg_path), end_time_iso])
    assert proc.returncode == 0, f"background.js probe failed: {proc.stderr}"
    return json.loads(proc.stdout)


def test_t2_f10_01_fail_closed_cached_policy_when_daemon_unreachable() -> None:
    res = _run_bg_offline_cache_probe("2099-11-30T08:00:00Z")
    assert res["hasNav"] is True
    assert any(r["tabId"] == 42 and "blocked.html" in r["url"] for r in res["redirected"])
    assert not any(r["tabId"] == 43 for r in res["redirected"])


def test_t2_f10_02_cached_policy_auto_expires_after_end_time_offline() -> None:
    res = _run_bg_offline_cache_probe("2020-01-01T00:00:00Z")
    assert res["hasNav"] is True
    assert not any(r["tabId"] == 42 for r in res["redirected"])


def test_t2_f10_03_redirect_loop_prevention_on_blocked_html_and_loopback() -> None:
    policy = {
        "schema_version": 1,
        "session_active": True,
        "web_whitelist_only": True,
        "web_rules": [],
    }
    urls = [
        "chrome-extension://abcdef123456/blocked.html?url=https://youtube.com",
        "http://127.0.0.1:48921/policy",
        "http://localhost:48921/status",
    ]
    results = run_node_matcher_batch([{"url": u, "policy": policy} for u in urls])
    for u, r in zip(urls, results):
        assert r["allowed"] is True, f"Redirect loop risk on {u}: {r}"


def test_t2_f10_04_extension_settings_pages_handled_without_loop() -> None:
    policy = {"schema_version": 1, "session_active": True, "web_whitelist_only": True, "web_rules": []}
    urls = ["chrome://extensions", "brave://extensions", "edge://extensions"]
    results = run_node_matcher_batch([{"url": u, "policy": policy} for u in urls])
    for u, r in zip(urls, results):
        assert isinstance(r["allowed"], bool)
        assert r["allowed"] is True, f"Non-HTTP browser extension page {u} should not redirect-loop"


def test_t2_f10_05_blocked_js_xss_and_malformed_query_safety() -> None:
    blocked_js = PROJECT_ROOT / "extension" / "blocked.js"
    harness = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const elements = {};
function mkEl(id) {
  if (!elements[id]) elements[id] = { id, textContent: '', innerHTML: '', style: {} };
  return elements[id];
}
const listeners = {};
const sandbox = {
  window: { location: { search: '?url=%3Cscript%3Ealert(1)%3C%2Fscript%3E&end=invalid-date&reason=' } },
  location: { search: '?url=%3Cscript%3Ealert(1)%3C%2Fscript%3E&end=invalid-date&reason=' },
  document: {
    getElementById: mkEl,
    querySelector: (s) => mkEl(s),
    addEventListener: (ev, cb) => { listeners[ev] = cb; },
  },
  URLSearchParams,
  Date,
  setInterval: () => 1,
  clearInterval: () => {},
  console,
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), sandbox);
if (listeners['DOMContentLoaded']) listeners['DOMContentLoaded']();
for (const el of Object.values(elements)) {
  if (el.innerHTML) {
    console.error('Unexpected innerHTML mutation:', el.innerHTML);
    process.exit(2);
  }
}
process.stdout.write('xss-safe-ok');
"""
    res = run_node_script(harness, args=[str(blocked_js)])
    assert res.returncode == 0, res.stderr
    assert "xss-safe-ok" in res.stdout


def test_t2_f10_06_manifest_mv3_prohibitions_check() -> None:
    manifest = json.loads((PROJECT_ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
    assert "scripts" not in manifest.get("background", {})
    assert "browser_action" not in manifest
    assert "webRequestBlocking" not in manifest.get("permissions", [])
    csp = json.dumps(manifest.get("content_security_policy", ""))
    assert "unsafe-eval" not in csp


# ---------------------------------------------------------------------------
# F11: Desktop UI Boundaries (T2-F11-01 .. T2-F11-06)
# ---------------------------------------------------------------------------


def test_t2_f11_01_smoke_test_succeeds_without_running_daemon(isolated_env: Any) -> None:
    require_module("focusforge.ui.app")
    proc = subprocess.run(
        [sys.executable, "-m", "focusforge.ui.app", "--smoke-test"],
        cwd=str(PROJECT_ROOT),
        env=isolated_env.env_dict(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr


def _walk_tk_widgets(root_widget: Any) -> list[Any]:
    items = [root_widget]
    for child in root_widget.winfo_children():
        items.extend(_walk_tk_widgets(child))
    return items


def _is_widget_disabled(widget: Any) -> bool:
    try:
        instate = getattr(widget, "instate", None)
        if callable(instate) and instate(["disabled"]):
            return True
    except Exception:
        pass
    try:
        return str(widget.cget("state")).lower() == "disabled"
    except Exception:
        return False


def _refresh_ui_view(view: Any, status_payload: dict[str, Any] | None = None) -> None:
    for m_name in ("apply_status", "set_status", "update_status", "refresh", "reload", "load_state"):
        fn = getattr(view, m_name, None)
        if callable(fn):
            try:
                call_with_signature(fn, status=status_payload, data=status_payload)
            except TypeError:
                fn()


def _snapshot_label_texts(view: Any) -> dict[int, str]:
    import tkinter as tk
    from tkinter import ttk

    snap: dict[int, str] = {}
    for w in _walk_tk_widgets(view):
        if isinstance(w, (tk.Label, ttk.Label)):
            try:
                snap[id(w)] = str(w.cget("text") or "").strip()
            except Exception:
                pass
    return snap


def _collect_feedback_text(
    view: Any,
    captured_dialogs: list[tuple[str, str]],
    baseline_labels: dict[int, str] | None = None,
) -> str:
    import tkinter as tk
    from tkinter import ttk

    parts = [f"{title} {msg}" for title, msg in captured_dialogs]
    for w in _walk_tk_widgets(view):
        if isinstance(w, (tk.Label, ttk.Label)):
            try:
                txt = str(w.cget("text") or "").strip()
                if not txt:
                    continue
                if baseline_labels is None or id(w) not in baseline_labels or baseline_labels[id(w)] != txt:
                    parts.append(txt)
            except Exception:
                pass
    return " | ".join(parts).lower()


def test_t2_f11_02_ui_locked_state_controls_disablement(
    isolated_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    init_db_adapter(isolated_env.db_path)
    web_mod = require_module("focusforge.ui.views.web_control")
    app_ctrl_mod = require_module("focusforge.ui.views.app_control")
    web_cls = next((o for n, o in inspect.getmembers(web_mod, inspect.isclass) if o.__module__ == web_mod.__name__ and "web" in n.lower()), None)
    app_cls = next((o for n, o in inspect.getmembers(app_ctrl_mod, inspect.isclass) if o.__module__ == app_ctrl_mod.__name__ and "app" in n.lower()), None)
    assert web_cls is not None and app_cls is not None

    dialogs: list[tuple[str, str]] = []
    monkeypatch.setattr(messagebox, "showerror", lambda t, m, **kw: dialogs.append((str(t), str(m))))
    monkeypatch.setattr(messagebox, "showwarning", lambda t, m, **kw: dialogs.append((str(t), str(m))))
    monkeypatch.setattr(filedialog, "askopenfilename", lambda *a, **kw: "")
    monkeypatch.setattr(filedialog, "askdirectory", lambda *a, **kw: "")

    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"})["ok"] is True
        prof_before = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 1800, "lock_type": "TIMER"})["ok"] is True
        locked_status = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_status"})["data"]

        root = tk.Tk()
        root.withdraw()
        try:
            wv = call_with_signature(web_cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
            av = call_with_signature(app_cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
            _refresh_ui_view(wv, locked_status)
            _refresh_ui_view(av, locked_status)
            root.update_idletasks()

            web_controls = [w for w in _walk_tk_widgets(wv) if isinstance(w, (tk.Button, ttk.Button, tk.Checkbutton, ttk.Checkbutton))]
            app_controls = [w for w in _walk_tk_widgets(av) if isinstance(w, (tk.Button, ttk.Button, tk.Checkbutton, ttk.Checkbutton))]
            assert web_controls and app_controls
            assert any(_is_widget_disabled(w) for w in web_controls), "WebControlView must disable weakening controls when locked"
            assert any(_is_widget_disabled(w) for w in app_controls), "AppControlView must disable weakening controls when locked"

            # Attempt invoking any still-enabled buttons in both views; DB must remain unweakened
            for w in web_controls + app_controls:
                if not _is_widget_disabled(w) and isinstance(w, (tk.Button, ttk.Button)):
                    w.invoke()
            root.update_idletasks()

            prof_after = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
            assert prof_after["profile"]["web_whitelist_only"] is True
            assert prof_after["allowed_apps"] == prof_before["allowed_apps"]
            assert any(r["pattern"] == "youtube.com" and r["rule_type"] == "BLOCK" for r in prof_after["web_rules"])
        finally:
            root.destroy()
    finally:
        stop_server_adapter(ipc_srv)


def test_t2_f11_03_overview_invalid_duration_validation(
    isolated_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tkinter as tk
    from tkinter import messagebox, ttk

    init_db_adapter(isolated_env.db_path)
    overview_mod = require_module("focusforge.ui.views.overview")
    cls = next((o for n, o in inspect.getmembers(overview_mod, inspect.isclass) if o.__module__ == overview_mod.__name__ and "overview" in n.lower()), None)
    assert cls is not None

    dialogs: list[tuple[str, str]] = []
    monkeypatch.setattr(messagebox, "showerror", lambda t, m, **kw: dialogs.append((str(t), str(m))))
    monkeypatch.setattr(messagebox, "showwarning", lambda t, m, **kw: dialogs.append((str(t), str(m))))

    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        root = tk.Tk()
        root.withdraw()
        try:
            view = call_with_signature(cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
            _refresh_ui_view(view)
            root.update_idletasks()

            duration_var = next(
                (getattr(view, attr) for attr in ("duration_var", "minutes_var", "duration_minutes_var", "hours_var") if hasattr(view, attr)),
                None,
            )
            entries = [w for w in _walk_tk_widgets(view) if isinstance(w, (tk.Entry, ttk.Entry, tk.Spinbox))]
            duration_entry = getattr(view, "duration_entry", None) or (entries[0] if entries else None)
            assert duration_var is not None or duration_entry is not None, "OverviewView lacks duration input control"

            buttons = [w for w in _walk_tk_widgets(view) if isinstance(w, (tk.Button, ttk.Button))]
            start_btn = next((b for b in buttons if "start" in str(b.cget("text")).lower()), None)
            start_fn = next((getattr(view, m) for m in ("on_start", "start_session", "_on_start") if callable(getattr(view, m, None))), None)
            assert start_btn is not None or start_fn is not None, "OverviewView lacks start button/action"

            baseline_labels = _snapshot_label_texts(view)
            for bad_val in ("", "0", "-5", "abc"):
                dialogs.clear()
                if duration_var is not None:
                    duration_var.set(bad_val)
                if duration_entry is not None and not _is_widget_disabled(duration_entry):
                    duration_entry.delete(0, "end")
                    duration_entry.insert(0, bad_val)

                if start_btn is not None:
                    start_btn.invoke()
                elif start_fn is not None:
                    start_fn()
                root.update_idletasks()

                conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
                assert conn.execute("SELECT COUNT(*) FROM FOCUS_SESSIONS;").fetchone()[0] == 0
                fb = _collect_feedback_text(view, dialogs, baseline_labels=baseline_labels)
                assert any(
                    tok in fb
                    for tok in (
                        "invalid",
                        "error",
                        "wrong",
                        "incorrect",
                        "failed",
                        "positive",
                        "greater",
                        "must",
                        "empty",
                        "required",
                        "cannot",
                        "reject",
                        "denied",
                        "mismatch",
                        "number",
                        "valid",
                    )
                ), (
                    f"Expected validation feedback for duration={bad_val!r}, got {fb!r}"
                )
        finally:
            root.destroy()
    finally:
        stop_server_adapter(ipc_srv)


def test_t2_f11_04_random_text_unlock_feedback_in_overview_ui(
    isolated_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tkinter as tk
    from tkinter import messagebox, ttk

    init_db_adapter(isolated_env.db_path)
    overview_mod = require_module("focusforge.ui.views.overview")
    cls = next((o for n, o in inspect.getmembers(overview_mod, inspect.isclass) if o.__module__ == overview_mod.__name__ and "overview" in n.lower()), None)
    assert cls is not None

    dialogs: list[tuple[str, str]] = []
    monkeypatch.setattr(messagebox, "showerror", lambda t, m, **kw: dialogs.append((str(t), str(m))))
    monkeypatch.setattr(messagebox, "showwarning", lambda t, m, **kw: dialogs.append((str(t), str(m))))

    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        started = send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "start_session", "duration_seconds": 1800, "lock_type": "RANDOM_TEXT", "lock_secret": "ForgeUnlock99"},
        )
        assert started["ok"] is True

        root = tk.Tk()
        root.withdraw()
        try:
            view = call_with_signature(cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
            _refresh_ui_view(view, started["data"])
            root.update_idletasks()

            secret_var = next(
                (getattr(view, attr) for attr in ("unlock_secret_var", "secret_var", "unlock_var") if hasattr(view, attr)),
                None,
            )
            entries = [w for w in _walk_tk_widgets(view) if isinstance(w, (tk.Entry, ttk.Entry))]
            secret_entry = getattr(view, "unlock_entry", None) or getattr(view, "secret_entry", None) or (entries[-1] if entries else None)
            assert secret_var is not None or secret_entry is not None, "OverviewView lacks unlock secret input control"

            buttons = [w for w in _walk_tk_widgets(view) if isinstance(w, (tk.Button, ttk.Button))]
            unlock_btn = next((b for b in buttons if "unlock" in str(b.cget("text")).lower()), None)
            unlock_fn = next((getattr(view, m) for m in ("on_unlock", "unlock_session", "_on_unlock") if callable(getattr(view, m, None))), None)
            assert unlock_btn is not None or unlock_fn is not None, "OverviewView lacks unlock button/action"

            baseline_labels = _snapshot_label_texts(view)
            for bad_secret in ("", "wrong-secret"):
                dialogs.clear()
                if secret_var is not None:
                    secret_var.set(bad_secret)
                if secret_entry is not None and not _is_widget_disabled(secret_entry):
                    secret_entry.delete(0, "end")
                    secret_entry.insert(0, bad_secret)

                if unlock_btn is not None:
                    unlock_btn.invoke()
                elif unlock_fn is not None:
                    unlock_fn()
                root.update_idletasks()

                st = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_status"})["data"]
                assert st["session_active"] is True
                fb = _collect_feedback_text(view, dialogs, baseline_labels=baseline_labels)
                assert any(
                    tok in fb
                    for tok in (
                        "invalid",
                        "error",
                        "wrong",
                        "incorrect",
                        "failed",
                        "must",
                        "empty",
                        "required",
                        "cannot",
                        "reject",
                        "denied",
                        "mismatch",
                        "match",
                    )
                ), (
                    f"Expected unlock rejection feedback for secret={bad_secret!r}, got {fb!r}"
                )
        finally:
            root.destroy()
    finally:
        stop_server_adapter(ipc_srv)


def test_t2_f11_05_non_destructive_guarantee_after_smoke_test(isolated_env: Any) -> None:
    require_module("focusforge.ui.app")
    proc = subprocess.run(
        [sys.executable, "-m", "focusforge.ui.app", "--smoke-test"],
        cwd=str(PROJECT_ROOT),
        env=isolated_env.env_dict(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    if isolated_env.db_path.exists():
        conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
        count = conn.execute("SELECT COUNT(*) FROM FOCUS_SESSIONS;").fetchone()[0]
        assert count == 0


def test_t2_f11_06_lightweight_stdlib_tkinter_no_heavy_gui_frameworks() -> None:
    ui_dir = PROJECT_ROOT / "focusforge" / "ui"
    assert ui_dir.exists()
    heavy = ("pyqt", "pyside", "wxpython", "cefpython", "webview", "electron")
    for p in ui_dir.rglob("*.py"):
        low = p.read_text(encoding="utf-8", errors="replace").lower()
        for h in heavy:
            assert f"import {h}" not in low and f"from {h}" not in low
