"""Tier 1 E2E Feature Coverage Tests: F5..F12 (48 tests).

Covers:
- F5: AppEnforcer & Process Tree (T1-F5-01..06)
- F6: HostsEnforcer (T1-F6-01..06)
- F7: LocalApiServer & Named Pipe IPC (T1-F7-01..06)
- F8: Tamper Protection & Daemon Loop (T1-F8-01..06)
- F9: Service Registration Scripts (T1-F9-01..06)
- F10: Chromium MV3 Extension (T1-F10-01..06)
- F11: Desktop UI 4 Views + Theme (T1-F11-01..06)
- F12: Scope Guardrails R5 (T1-F12-01..06)
"""

from __future__ import annotations

import ast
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
    open_sqlite_conn,
    parse_ps1_ast,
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

pytestmark = pytest.mark.tier1


def _run_app_enforcer_cycle(
    allowed_apps: list[dict[str, Any]],
    windows: list[dict[str, Any]],
    processes: dict[int, dict[str, Any]],
    mode: str = "MINIMIZE",
    self_pids: set[int] | None = None,
) -> dict[str, list[Any]]:
    """Invoke AppEnforcer with injected window/process providers and capture minimize/kill actions."""
    minimized: list[int] = []
    killed: list[int] = []

    def _get_windows() -> list[dict[str, Any]]:
        return list(windows)

    def _get_proc(pid: int) -> dict[str, Any] | None:
        return processes.get(pid)

    def _minimize(hwnd: int) -> bool:
        minimized.append(hwnd)
        return True

    def _kill(pid: int) -> bool:
        killed.append(pid)
        return True

    enforcer = create_app_enforcer(
        allowed_apps=allowed_apps,
        app_enforcement_mode=mode,
        window_enumerator=_get_windows,
        process_lookup=_get_proc,
        process_map=processes,
        minimize_fn=_minimize,
        kill_fn=_kill,
        self_pids=self_pids or set(),
    )

    for method_name in ("enforce_once", "enforce_cycle", "run_once", "step", "enforce"):
        fn = getattr(enforcer, method_name, None)
        if callable(fn):
            call_with_signature(
                fn,
                allowed_apps=allowed_apps,
                app_enforcement_mode=mode,
                windows=windows,
                processes=processes,
                process_map=processes,
                minimize_fn=_minimize,
                kill_fn=_kill,
            )
            return {"minimized": minimized, "killed": killed}

    raise AssertionError("AppEnforcer lacks enforce_once/enforce_cycle/enforce contract")


def _apply_hosts(enforcer: Any, rules: list[Any]) -> Any:
    return call_first_method(
        enforcer,
        ("apply", "apply_rules", "sync_rules", "enforce"),
        rules=rules,
        web_rules=rules,
        blocked_domains=rules,
    )


def _verify_restore_hosts(enforcer: Any, rules: list[Any] | None = None) -> Any:
    for name in ("verify_and_restore", "check_and_restore", "restore_if_tampered", "verify_integrity"):
        fn = getattr(enforcer, name, None)
        if callable(fn):
            return call_with_signature(fn, rules=rules, web_rules=rules)
    raise AttributeError("HostsEnforcer lacks verify_and_restore/verify_integrity")


def _remove_hosts(enforcer: Any) -> Any:
    return call_first_method(enforcer, ("remove", "cleanup", "clear", "restore_backup"))


# ---------------------------------------------------------------------------
# F5: AppEnforcer & Process Tree (T1-F5-01 .. T1-F5-06)
# ---------------------------------------------------------------------------


def test_t1_f5_01_direct_whitelisted_app_allowed() -> None:
    allowed = [{"exe_name": "Code.exe", "exe_path": "", "allow_children": True}]
    windows = [{"hwnd": 1001, "pid": 100, "title": "VS Code", "visible": True, "minimized": False}]
    procs = {100: {"pid": 100, "ppid": 10, "name": "Code.exe", "exe": r"C:\Apps\Code.exe", "create_time": 10.0}}

    actions = _run_app_enforcer_cycle(allowed, windows, procs, mode="FORCE_CLOSE")
    assert actions["minimized"] == []
    assert actions["killed"] == []


def test_t1_f5_02_child_process_inheritance_allow_children_true() -> None:
    allowed = [{"exe_name": "Code.exe", "exe_path": "", "allow_children": True}]
    windows = [{"hwnd": 1002, "pid": 102, "title": "Python Output", "visible": True, "minimized": False}]
    procs = {
        100: {"pid": 100, "ppid": 10, "name": "Code.exe", "exe": r"C:\Apps\Code.exe", "create_time": 10.0},
        101: {"pid": 101, "ppid": 100, "name": "powershell.exe", "exe": r"C:\Windows\powershell.exe", "create_time": 11.0},
        102: {"pid": 102, "ppid": 101, "name": "python.exe", "exe": r"C:\Python\python.exe", "create_time": 12.0},
    }
    actions = _run_app_enforcer_cycle(allowed, windows, procs, mode="FORCE_CLOSE")
    assert actions["minimized"] == []
    assert actions["killed"] == []


def test_t1_f5_03_non_whitelisted_app_minimize_action() -> None:
    allowed = [
        {"exe_name": "Code.exe", "exe_path": "", "allow_children": True},
        {"exe_name": "explorer.exe", "exe_path": "", "allow_children": False},
    ]
    windows = [{"hwnd": 2001, "pid": 200, "title": "Discord", "visible": True, "minimized": False}]
    procs = {
        10: {"pid": 10, "ppid": 1, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 1.0},
        200: {"pid": 200, "ppid": 10, "name": "discord.exe", "exe": r"C:\Users\u\Discord.exe", "create_time": 20.0},
    }
    actions = _run_app_enforcer_cycle(allowed, windows, procs, mode="MINIMIZE")
    assert 2001 in actions["minimized"]
    assert actions["killed"] == []


def test_t1_f5_04_non_whitelisted_app_force_close_action() -> None:
    allowed = [{"exe_name": "Code.exe", "exe_path": "", "allow_children": True}]
    windows = [{"hwnd": 2002, "pid": 201, "title": "Notepad", "visible": True, "minimized": False}]
    procs = {
        201: {"pid": 201, "ppid": 10, "name": "notepad.exe", "exe": r"C:\Windows\notepad.exe", "create_time": 21.0},
    }
    actions = _run_app_enforcer_cycle(allowed, windows, procs, mode="FORCE_CLOSE")
    assert 201 in actions["killed"]


def test_t1_f5_05_non_empty_exe_path_matching_constraint() -> None:
    allowed = [{"exe_name": "tool.exe", "exe_path": r"C:\Trusted\tool.exe", "allow_children": False}]
    windows = [
        {"hwnd": 3001, "pid": 301, "title": "Trusted Tool", "visible": True, "minimized": False},
        {"hwnd": 3002, "pid": 302, "title": "Untrusted Tool", "visible": True, "minimized": False},
    ]
    procs = {
        301: {"pid": 301, "ppid": 10, "name": "tool.exe", "exe": r"C:\Trusted\tool.exe", "create_time": 30.0},
        302: {"pid": 302, "ppid": 10, "name": "tool.exe", "exe": r"C:\Temp\tool.exe", "create_time": 31.0},
    }
    actions = _run_app_enforcer_cycle(allowed, windows, procs, mode="FORCE_CLOSE")
    assert 301 not in actions["killed"]
    assert 302 in actions["killed"]


def test_t1_f5_06_real_win32_enumwindows_defensive_smoke(managed_processes: Any) -> None:
    proc = managed_processes.spawn_tk_window("FocusForgeEnumProbe")
    enforcer = create_app_enforcer()
    enum_fn = None
    for name in ("enumerate_visible_windows", "enumerate_windows", "get_visible_windows"):
        cand = getattr(enforcer, name, None)
        if callable(cand):
            enum_fn = cand
            break
    assert enum_fn is not None, "AppEnforcer lacks enumerate_visible_windows/enumerate_windows"
    windows = enum_fn()
    assert isinstance(windows, list)
    assert proc.poll() is None


# ---------------------------------------------------------------------------
# F6: HostsEnforcer (T1-F6-01 .. T1-F6-06)
# ---------------------------------------------------------------------------


def test_t1_f6_01_initial_backup_creation(isolated_env: Any) -> None:
    baseline = "127.0.0.1 localhost\n# user comment\n"
    isolated_env.hosts_path.write_text(baseline, encoding="utf-8")
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)

    _apply_hosts(enforcer, [
        {"pattern": "youtube.com", "rule_type": "BLOCK"},
        {"pattern": "reddit.com", "rule_type": "BLOCK"},
    ])
    bak = isolated_env.tmp_path / "hosts.focusforge.bak"
    assert bak.exists()
    assert bak.read_text(encoding="utf-8") == baseline

    # Modify rule set and re-apply; backup MUST NOT be overwritten
    _apply_hosts(enforcer, [{"pattern": "twitch.tv", "rule_type": "BLOCK"}])
    assert bak.read_text(encoding="utf-8") == baseline


def test_t1_f6_02_managed_entry_insertion(isolated_env: Any) -> None:
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n# keep\n", encoding="utf-8")
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)

    _apply_hosts(enforcer, [
        {"pattern": "youtube.com", "rule_type": "BLOCK"},
        {"pattern": "reddit.com", "rule_type": "BLOCK"},
        {"pattern": "github.com", "rule_type": "ALLOW"},
    ])
    content = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in content
    assert "# keep" in content
    assert "youtube.com" in content
    assert "reddit.com" in content
    assert "# FocusForge-Managed" in content
    assert "github.com" not in content


def test_t1_f6_03_integrity_verification_and_restoration(isolated_env: Any) -> None:
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    rules = [{"pattern": "youtube.com", "rule_type": "BLOCK"}]
    _apply_hosts(enforcer, rules)

    # Simulate external tampering deleting youtube.com line
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    res = _verify_restore_hosts(enforcer, rules)
    content = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "youtube.com" in content
    assert "# FocusForge-Managed" in content
    if isinstance(res, dict) and "tampered" in res:
        assert res["tampered"] is True


def test_t1_f6_04_clean_removal_preserves_baseline(isolated_env: Any) -> None:
    baseline = "127.0.0.1 localhost\n# user comment\n"
    isolated_env.hosts_path.write_text(baseline, encoding="utf-8")
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)

    _apply_hosts(enforcer, [{"pattern": "youtube.com", "rule_type": "BLOCK"}])
    assert "# FocusForge-Managed" in isolated_env.hosts_path.read_text(encoding="utf-8")

    _remove_hosts(enforcer)
    after = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "# FocusForge-Managed" not in after
    assert "youtube.com" not in after
    assert "127.0.0.1 localhost" in after
    assert "# user comment" in after


def test_t1_f6_05_idempotent_repeated_apply(isolated_env: Any) -> None:
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    rules = [{"pattern": "youtube.com", "rule_type": "BLOCK"}]
    for _ in range(3):
        _apply_hosts(enforcer, rules)
    lines = [
        ln for ln in isolated_env.hosts_path.read_text(encoding="utf-8").splitlines()
        if "youtube.com" in ln
    ]
    assert len(lines) == 1


def test_t1_f6_06_non_admin_permission_error_graceful_fallback(
    isolated_env: Any, readonly_hosts_factory: Any
) -> None:
    enforcer = create_hosts_enforcer(isolated_env.hosts_path, isolated_env.tmp_path)
    with readonly_hosts_factory(isolated_env.hosts_path):
        res = _apply_hosts(enforcer, [{"pattern": "youtube.com", "rule_type": "BLOCK"}])
    status = res if isinstance(res, str) else getattr(res, "status", None) or (res.get("status") if isinstance(res, dict) else getattr(enforcer, "status", None))
    assert status == "UNAVAILABLE_NO_ADMIN"


# ---------------------------------------------------------------------------
# F7: LocalApiServer & Named Pipe IPC (T1-F7-01 .. T1-F7-06)
# ---------------------------------------------------------------------------


def test_t1_f7_01_http_get_policy_returns_policy_snapshot(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        code, headers, body = http_request_json(isolated_env.port, "GET", "/policy")
        assert code == 200
        assert "application/json" in headers.get("content-type", "")
        assert body["schema_version"] == 1
        assert body["profile_name"] == "Default Deep Work"
        assert isinstance(body["web_rules"], list)
    finally:
        stop_server_adapter(srv)


def test_t1_f7_02_http_get_status_returns_session_status(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        code, _, body = http_request_json(isolated_env.port, "GET", "/status")
        assert code == 200
        assert body["service_running"] is True
        assert isinstance(body["service_pid"], int)
        assert body["hosts_status"] in ("INACTIVE", "APPLIED", "UNAVAILABLE_NO_ADMIN", "ERROR")
        assert isinstance(body["tamper_warnings"], list)
    finally:
        stop_server_adapter(srv)


def test_t1_f7_03_http_post_heartbeat_updates_extension_liveness(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        code, _, hb = http_request_json(
            isolated_env.port,
            "POST",
            "/heartbeat",
            {
                "extension_id": "ext1",
                "version": "0.1.0",
                "browser": "Brave",
                "timestamp_utc": models.format_utc(models.utc_now()),
            },
        )
        assert code == 200
        assert hb["ok"] is True
        assert "server_time_utc" in hb

        _, _, status = http_request_json(isolated_env.port, "GET", "/status")
        assert status["extension_connected"] is True
        assert status["last_extension_heartbeat_utc"] is not None
    finally:
        stop_server_adapter(srv)


def test_t1_f7_04_named_pipe_get_status_and_get_profile(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        st_resp = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_status"})
        assert st_resp["ok"] is True
        assert "service_running" in st_resp["data"]

        pr_resp = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})
        assert pr_resp["ok"] is True
        assert "profile" in pr_resp["data"]
        assert "allowed_apps" in pr_resp["data"]
        assert "web_rules" in pr_resp["data"]
    finally:
        stop_server_adapter(ipc_srv)


def test_t1_f7_05_named_pipe_start_and_unlock_none_session(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        started = send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
        )
        assert started["ok"] is True
        assert started["data"]["session_active"] is True
        assert started["data"]["lock_type"] == "NONE"

        unlocked = send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": ""})
        assert unlocked["ok"] is True
        assert unlocked["data"]["session_active"] is False
    finally:
        stop_server_adapter(ipc_srv)


def test_t1_f7_06_named_pipe_profile_app_rule_crud_when_unlocked(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    api_srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        up = send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "update_profile", "app_enforcement_mode": "FORCE_CLOSE", "web_whitelist_only": False},
        )
        assert up["ok"] is True

        app_add = send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "add_allowed_app", "display_name": "WT", "exe_name": "wt.exe", "exe_path": "", "allow_children": True},
        )
        assert app_add["ok"] is True

        rule_add = send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "add_web_rule", "pattern": "arxiv.org", "rule_type": "ALLOW"},
        )
        assert rule_add["ok"] is True

        _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
        assert policy["app_enforcement_mode"] == "FORCE_CLOSE"
        assert policy["web_whitelist_only"] is False
        assert any(r["pattern"] == "arxiv.org" for r in policy["web_rules"])

        prof = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
        added_app_id = next(a["id"] for a in prof["allowed_apps"] if a["exe_name"].lower() == "wt.exe")
        added_rule_id = next(r["id"] for r in prof["web_rules"] if r["pattern"] == "arxiv.org")

        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "remove_allowed_app", "app_id": added_app_id})["ok"] is True
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "remove_web_rule", "rule_id": added_rule_id})["ok"] is True
    finally:
        stop_server_adapter(ipc_srv)
        stop_server_adapter(api_srv)


# ---------------------------------------------------------------------------
# F8: Tamper Protection & Daemon Loop (T1-F8-01 .. T1-F8-06)
# ---------------------------------------------------------------------------


def test_t1_f8_01_ui_close_independence(isolated_env: Any, managed_processes: Any) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes)
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"},
    )
    assert started["ok"] is True

    # Simulate UI closing (no open IPC client); daemon keeps serving active session
    time.sleep(1.5)
    code, _, status = http_request_json(isolated_env.port, "GET", "/status")
    assert code == 200
    assert status["service_running"] is True
    assert status["session_active"] is True


def test_t1_f8_02_startup_recovery_restores_session_and_hosts(isolated_env: Any, managed_processes: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])
    repo_add_web_rule(repos["rules"], profile.id, "youtube.com", "BLOCK")
    now = models.utc_now()
    repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(seconds=600)),
        "TIMER",
        "",
        "ACTIVE",
    )

    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    time.sleep(0.5)
    _, _, status = http_request_json(isolated_env.port, "GET", "/status")
    assert status["session_active"] is True
    assert "youtube.com" in isolated_env.hosts_path.read_text(encoding="utf-8")


def test_t1_f8_03_periodic_hosts_integrity_self_healing(isolated_env: Any, managed_processes: Any) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"},
    )["ok"] is True
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"},
    )["ok"] is True

    time.sleep(0.5)
    assert "youtube.com" in isolated_env.hosts_path.read_text(encoding="utf-8")

    # Externally tamper temp hosts
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    deadline = time.monotonic() + 4.0
    restored = False
    while time.monotonic() < deadline:
        if "youtube.com" in isolated_env.hosts_path.read_text(encoding="utf-8"):
            restored = True
            break
        time.sleep(0.15)
    assert restored is True


def test_t1_f8_04_extension_heartbeat_freshness_clears_stale_warning(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150, heartbeat_timeout_s=0.8)
    models = require_module("focusforge.core.models")
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
    )["ok"] is True

    code, _, hb = http_request_json(
        isolated_env.port,
        "POST",
        "/heartbeat",
        {
            "extension_id": "ext-fresh",
            "version": "0.1.0",
            "browser": "Brave",
            "timestamp_utc": models.format_utc(models.utc_now()),
        },
    )
    assert code == 200 and hb["ok"] is True

    _, _, status = http_request_json(isolated_env.port, "GET", "/status")
    assert status["extension_connected"] is True
    assert not any("heartbeat" in w.lower() or "extension" in w.lower() for w in status["tamper_warnings"])


def test_t1_f8_05_single_instance_daemon_protection(isolated_env: Any, managed_processes: Any) -> None:
    d1 = spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=200)
    d2 = subprocess.Popen(
        [sys.executable, "-m", "focusforge.service.daemon"],
        cwd=str(PROJECT_ROOT),
        env=isolated_env.env_dict({"FOCUSFORGE_POLL_INTERVAL_MS": "200"}),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    managed_processes.track(d2)
    rc2 = d2.wait(timeout=6.0)
    assert rc2 is not None
    assert d1.poll() is None
    code, _, status = http_request_json(isolated_env.port, "GET", "/status")
    assert code == 200 and status["service_running"] is True


def test_t1_f8_06_natural_timer_expiration_completes_and_cleans_hosts(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"},
    )["ok"] is True
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 2, "lock_type": "TIMER"},
    )["ok"] is True

    deadline = time.monotonic() + 6.0
    final_status = None
    while time.monotonic() < deadline:
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        if st["session_active"] is False:
            final_status = st
            break
        time.sleep(0.2)

    assert final_status is not None
    assert final_status["hosts_status"] == "INACTIVE"
    assert "# FocusForge-Managed" not in isolated_env.hosts_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# F9: Service Registration Scripts (T1-F9-01 .. T1-F9-06)
# ---------------------------------------------------------------------------


def test_t1_f9_01_presence_of_all_four_powershell_scripts() -> None:
    scripts_dir = PROJECT_ROOT / "scripts"
    for name in ("start_daemon.ps1", "start_ui.ps1", "register_service.ps1", "unregister_service.ps1"):
        p = scripts_dir / name
        assert p.exists(), f"Missing {p}"
        assert p.stat().st_size > 0


def test_t1_f9_02_powershell_ast_syntax_validation() -> None:
    scripts_dir = PROJECT_ROOT / "scripts"
    for name in ("start_daemon.ps1", "start_ui.ps1", "register_service.ps1", "unregister_service.ps1"):
        parsed = parse_ps1_ast(scripts_dir / name)
        assert parsed["errorCount"] == 0, f"Syntax errors in {name}: {parsed['errors']}"


def test_t1_f9_03_register_service_supports_onlogon_and_elevated_switch() -> None:
    ps1 = PROJECT_ROOT / "scripts" / "register_service.ps1"
    parsed = parse_ps1_ast(ps1)
    assert parsed["errorCount"] == 0
    assert any(p.lower() == "elevated" for p in parsed["params"]), f"Expected -Elevated param, got {parsed['params']}"
    text = ps1.read_text(encoding="utf-8")
    assert "ONLOGON" in text.upper()


def test_t1_f9_04_start_daemon_targets_pythonw_and_daemon_module() -> None:
    ps1 = PROJECT_ROOT / "scripts" / "start_daemon.ps1"
    text = ps1.read_text(encoding="utf-8")
    assert "pythonw" in text.lower()
    assert ("focusforge.service.daemon" in text) or ("daemon.py" in text)


def test_t1_f9_05_start_ui_launches_ui_app() -> None:
    ps1 = PROJECT_ROOT / "scripts" / "start_ui.ps1"
    text = ps1.read_text(encoding="utf-8")
    assert ("focusforge.ui.app" in text) or ("app.py" in text)
    assert ("start_daemon" in text.lower()) or ("daemon" in text.lower())


def test_t1_f9_06_unregister_service_cleans_registered_tasks() -> None:
    reg_text = (PROJECT_ROOT / "scripts" / "register_service.ps1").read_text(encoding="utf-8")
    unreg_text = (PROJECT_ROOT / "scripts" / "unregister_service.ps1").read_text(encoding="utf-8")
    assert "FocusForge" in reg_text
    assert "FocusForge" in unreg_text
    assert ("Unregister-ScheduledTask" in unreg_text) or ("schtasks" in unreg_text.lower())


# ---------------------------------------------------------------------------
# F10: Chromium MV3 Extension (T1-F10-01 .. T1-F10-06)
# ---------------------------------------------------------------------------


def test_t1_f10_01_valid_manifest_v3_structure_and_permissions() -> None:
    manifest_path = PROJECT_ROOT / "extension" / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    for perm in ("tabs", "webNavigation", "storage", "alarms"):
        assert perm in manifest.get("permissions", [])
    host_perms = manifest.get("host_permissions", [])
    assert "<all_urls>" in host_perms
    assert any("127.0.0.1:48921" in hp for hp in host_perms)
    assert manifest.get("background", {}).get("service_worker") == "background.js"


def test_t1_f10_02_matcher_js_evaluates_policy_snapshot() -> None:
    policy = {
        "schema_version": 1,
        "session_active": True,
        "web_whitelist_only": True,
        "web_rules": [
            {"id": 1, "pattern": "github.com", "rule_type": "ALLOW"},
            {"id": 2, "pattern": "github.com/trending", "rule_type": "BLOCK"},
            {"id": 3, "pattern": "youtube.com/watch?v=edu", "rule_type": "ALLOW"},
        ],
    }
    urls = [
        ("https://github.com/a", True),
        ("https://github.com/trending", False),
        ("https://youtube.com/watch?v=edu", True),
        ("https://youtube.com/shorts/1", False),
        ("http://127.0.0.1:48921/policy", True),
    ]
    results = run_node_matcher_batch([{"url": u, "policy": policy} for u, _ in urls])
    for (u, expected), res in zip(urls, results):
        assert res["allowed"] is expected, f"JS matcher mismatch for {u}: {res}"


def test_t1_f10_03_background_js_mv3_wiring_and_syntax() -> None:
    bg_path = PROJECT_ROOT / "extension" / "background.js"
    manifest_path = PROJECT_ROOT / "extension" / "manifest.json"
    assert bg_path.exists()
    assert manifest_path.exists()

    src = bg_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "alarms" in manifest.get("permissions", [])
    for token in ("alarms", "webNavigation", "tabs", "storage", "/policy", "/heartbeat", "blocked.html"):
        assert token in src, f"background.js missing expected MV3 contract token: {token}"

    check = subprocess.run(
        ["node", "--check", str(bg_path)],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        shell=False,
        timeout=10,
    )
    assert check.returncode == 0, f"background.js syntax error: {check.stderr}"

    harness = r"""
const bg = require(process.argv[1]);
const storageData = {};
const alarmsCreated = [];
const redirected = [];
const fetchCalls = [];
const navListeners = [];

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
    create: (name, opts) => { alarmsCreated.push({ name, opts }); },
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
    onBeforeNavigate: { addListener: (cb) => { navListeners.push(cb); } },
  },
  tabs: {
    onUpdated: { addListener: () => {} },
    query: async () => [],
    update: async (tabId, opts) => { redirected.push({ tabId, url: opts.url }); },
  },
};

const samplePolicy = {
  schema_version: 1,
  session_active: true,
  session_end_time_utc: '2099-11-30T08:00:00Z',
  web_whitelist_only: true,
  web_rules: [{ id: 1, pattern: 'github.com', rule_type: 'ALLOW' }],
};

const fetchFn = async (url, init) => {
  fetchCalls.push({ url, method: (init && init.method) || 'GET', body: init && init.body });
  if (url.endsWith('/policy')) {
    return { ok: true, status: 200, json: async () => samplePolicy };
  }
  if (url.endsWith('/heartbeat')) {
    return { ok: true, status: 200, json: async () => ({ ok: true, session_active: true }) };
  }
  return { ok: false, status: 404, json: async () => ({}) };
};

(async () => {
  const controller = bg.createExtensionController({
    chromeApi,
    fetchFn,
    nowFn: () => Date.parse('2026-11-30T06:00:00Z'),
  });
  try {
    await controller.ensureAlarm();
    await controller.syncPolicy({ sweep: false, force: true });
    const hb = await controller.sendHeartbeat();
    const blockedNav = await controller.handleNavigation(1, 'https://reddit.com/r/all', 0);
    const allowedNav = await controller.handleNavigation(2, 'https://github.com/org/repo', 0);
    const probeCtrl = bg.createExtensionController({ chromeApi, fetchFn });
    try {
      probeCtrl.registerListeners({ enableInterval: false });
    } finally {
      probeCtrl.stopPolling();
    }
    process.stdout.write(JSON.stringify({
      alarmsCreated,
      cachedPolicyPresent: Boolean(storageData[bg.STORAGE_KEYS.POLICY]),
      fetchUrls: fetchCalls.map((c) => `${c.method} ${c.url}`),
      hbOk: hb.ok,
      blockedNavAction: blockedNav.action,
      allowedNavAction: allowedNav.action,
      redirected,
      navListenerCount: navListeners.length,
    }));
  } finally {
    controller.stopPolling();
  }
})();
"""
    proc = run_node_script(harness, args=[str(bg_path)])
    assert proc.returncode == 0, f"background.js behavioral check failed: {proc.stderr}"
    out = json.loads(proc.stdout)
    assert len(out["alarmsCreated"]) >= 1
    assert out["cachedPolicyPresent"] is True
    assert any(u.endswith("/policy") for u in out["fetchUrls"])
    assert any(u.endswith("/heartbeat") for u in out["fetchUrls"])
    assert out["hbOk"] is True
    assert out["blockedNavAction"] == "REDIRECTED"
    assert out["allowedNavAction"] == "ALLOWED"
    assert any(r["tabId"] == 1 and "blocked.html" in r["url"] for r in out["redirected"])
    assert not any(r["tabId"] == 2 for r in out["redirected"])
    assert out["navListenerCount"] >= 1


def test_t1_f10_04_blocked_html_css_js_csp_and_dark_theme() -> None:
    ext = PROJECT_ROOT / "extension"
    html = (ext / "blocked.html").read_text(encoding="utf-8")
    css = (ext / "blocked.css").read_text(encoding="utf-8")
    assert (ext / "blocked.js").exists()

    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE), "Inline <script> violates MV3 CSP"
    assert "onclick=" not in html.lower()
    assert "blocked.css" in html
    assert "blocked.js" in html
    assert "#07090e" in css.lower()
    assert "#121324" in css.lower()
    assert ("#7c3aed" in css.lower()) or ("#3b82f6" in css.lower())


def test_t1_f10_05_blocked_js_query_parsing_and_countdown() -> None:
    blocked_js = PROJECT_ROOT / "extension" / "blocked.js"
    src = blocked_js.read_text(encoding="utf-8")
    assert "innerHTML" not in src, "blocked.js should use textContent, not innerHTML"

    harness = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const elements = {};
function mkEl(id) {
  if (!elements[id]) elements[id] = { id, textContent: '', value: '', style: {} };
  return elements[id];
}
const listeners = {};
const sandbox = {
  window: { location: { search: '?url=https%3A%2F%2Freddit.com%2Fr%2Fall&reason=WHITELIST_DEFAULT&end=2099-11-30T08:00:00Z' } },
  location: { search: '?url=https%3A%2F%2Freddit.com%2Fr%2Fall&reason=WHITELIST_DEFAULT&end=2099-11-30T08:00:00Z' },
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
const rendered = Object.values(elements).map(e => e.textContent).join(' | ');
if (!rendered.includes('reddit.com')) {
  console.error('Rendered DOM did not include blocked URL:', rendered);
  process.exit(2);
}
process.stdout.write(rendered);
"""
    res = run_node_script(harness, args=[str(blocked_js)])
    assert res.returncode == 0, f"blocked.js DOM harness failed: {res.stderr}"
    assert "reddit.com" in res.stdout


def test_t1_f10_06_cross_language_parity_corpus() -> None:
    policy = {
        "schema_version": 1,
        "session_active": True,
        "web_whitelist_only": True,
        "web_rules": [
            {"id": 1, "pattern": "github.com", "rule_type": "ALLOW"},
            {"id": 2, "pattern": "github.com/trending", "rule_type": "BLOCK"},
            {"id": 3, "pattern": "*.hackthebox.com", "rule_type": "ALLOW"},
            {"id": 4, "pattern": "youtube.com/watch?v=edu1", "rule_type": "ALLOW"},
            {"id": 5, "pattern": "docs.github.com", "rule_type": "ALLOW"},
            {"id": 6, "pattern": "docs.github.com/legacy", "rule_type": "BLOCK"},
        ],
    }
    urls = [
        "https://github.com/torvalds/linux",
        "https://www.github.com/user/repo",
        "https://gist.github.com/abc",
        "https://github.com/trending",
        "https://github.com/trending?since=weekly",
        "https://docs.github.com/en/actions",
        "https://docs.github.com/legacy/v1",
        "https://academy.hackthebox.com/modules",
        "https://app.eu.hackthebox.com/",
        "https://hackthebox.com/",
        "https://youtube.com/watch?v=edu1",
        "https://youtube.com/watch?v=other",
        "https://reddit.com/r/netsec",
        "https://evilgithub.com/",
        "http://127.0.0.1:48921/policy",
        "http://localhost:48921/status",
        "chrome-extension://xyz/blocked.html",
        "about:blank",
        "https://stackoverflow.com/questions",
        "https://not-github.com/github.com",
    ]
    js_results = run_node_matcher_batch([{"url": u, "policy": policy} for u in urls])
    for u, js_res in zip(urls, js_results):
        py_res = evaluate_url_adapter(
            u,
            policy["web_rules"],
            web_whitelist_only=True,
            session_active=True,
        )
        assert py_res["allowed"] is js_res["allowed"], (
            f"Parity mismatch for {u}: py={py_res}, js={js_res}"
        )


# ---------------------------------------------------------------------------
# F11: Desktop UI (4 Views + Theme) (T1-F11-01 .. T1-F11-06)
# ---------------------------------------------------------------------------


def test_t1_f11_01_ui_smoke_test_non_destructive_exit(isolated_env: Any) -> None:
    require_module("focusforge.ui.app")
    proc = subprocess.run(
        [sys.executable, "-m", "focusforge.ui.app", "--smoke-test"],
        cwd=str(PROJECT_ROOT),
        env=isolated_env.env_dict(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, f"UI smoke test failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "Traceback" not in proc.stderr


def test_t1_f11_02_theme_constants_match_focusforge_identity() -> None:
    theme = require_module("focusforge.ui.theme")
    values = [str(v).lower() for v in vars(theme).values() if isinstance(v, str)]
    assert "#07090e" in values
    assert "#121324" in values
    assert any(c in values for c in ("#7c3aed", "#8b5cf6", "#6d28d9"))
    assert any(c in values for c in ("#3b82f6", "#2563eb", "#60a5fa"))


def test_t1_f11_03_four_primary_views_present_and_instantiable(isolated_env: Any) -> None:
    import tkinter as tk

    init_db_adapter(isolated_env.db_path)
    app_mod = require_module("focusforge.ui.app")
    view_mods = [
        require_module("focusforge.ui.views.overview"),
        require_module("focusforge.ui.views.web_control"),
        require_module("focusforge.ui.views.app_control"),
        require_module("focusforge.ui.views.settings"),
    ]

    app_cls = getattr(app_mod, "FocusForgeApp", None)
    if app_cls is None:
        app_cls = next(
            (
                obj
                for name, obj in inspect.getmembers(app_mod, inspect.isclass)
                if obj.__module__ == app_mod.__name__ and "app" in name.lower()
            ),
            None,
        )
    assert app_cls is not None, "focusforge.ui.app lacks FocusForgeApp class"

    root = tk.Tk()
    root.withdraw()
    try:
        app = call_with_signature(
            app_cls,
            master=root,
            root=root,
            parent=root,
            db_path=isolated_env.db_path,
            pipe_name=isolated_env.pipe_name,
        )
        assert app is not None
        root.update_idletasks()

        views = getattr(app, "views", None)
        if views is None:
            views = getattr(app, "_views", None)
        if views is None:
            views = getattr(app, "tabs", None)

        def _walk(widget: Any) -> list[Any]:
            items = [widget]
            for child in widget.winfo_children():
                items.extend(_walk(child))
            return items

        descendants = _walk(root)
        view_values: list[Any] = []
        if isinstance(views, dict):
            view_values = list(views.values())
        elif isinstance(views, (list, tuple, set)):
            view_values = list(views)

        candidates = descendants + view_values
        for vmod in view_mods:
            v_classes = tuple(
                obj
                for _, obj in inspect.getmembers(vmod, inspect.isclass)
                if obj.__module__ == vmod.__name__
            )
            assert v_classes and any(isinstance(w, v_classes) for w in candidates), (
                f"View class from {vmod.__name__} not instantiated/rendered in FocusForgeApp"
            )
    finally:
        root.destroy()


def test_t1_f11_04_overview_view_exposes_controls_and_start_unlock(isolated_env: Any) -> None:
    import tkinter as tk

    init_db_adapter(isolated_env.db_path)
    overview_mod = require_module("focusforge.ui.views.overview")
    src = inspect.getsource(overview_mod)
    for token in ("MINIMIZE", "FORCE_CLOSE", "NONE", "TIMER", "RANDOM_TEXT"):
        assert token in src, f"Overview view missing expected mode option {token}"

    root = tk.Tk()
    root.withdraw()
    try:
        cls = next(
            (obj for name, obj in inspect.getmembers(overview_mod, inspect.isclass) if "overview" in name.lower()),
            None,
        )
        assert cls is not None
        view = call_with_signature(cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
        assert view is not None
    finally:
        root.destroy()


def test_t1_f11_05_web_and_app_control_views_reflect_profile(isolated_env: Any) -> None:
    import tkinter as tk

    init_db_adapter(isolated_env.db_path)
    web_mod = require_module("focusforge.ui.views.web_control")
    app_mod = require_module("focusforge.ui.views.app_control")
    web_src = inspect.getsource(web_mod)
    app_src = inspect.getsource(app_mod)
    assert "add_web_rule" in web_src and "remove_web_rule" in web_src
    assert "add_allowed_app" in app_src and "remove_allowed_app" in app_src

    root = tk.Tk()
    root.withdraw()
    try:
        web_cls = next((o for n, o in inspect.getmembers(web_mod, inspect.isclass) if "web" in n.lower()), None)
        app_cls = next((o for n, o in inspect.getmembers(app_mod, inspect.isclass) if "app" in n.lower()), None)
        assert web_cls is not None and app_cls is not None
        wv = call_with_signature(web_cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
        av = call_with_signature(app_cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
        assert wv is not None and av is not None
    finally:
        root.destroy()


def test_t1_f11_06_settings_view_shows_status_and_chromium_guide(isolated_env: Any) -> None:
    import tkinter as tk

    settings_mod = require_module("focusforge.ui.views.settings")
    src = inspect.getsource(settings_mod)
    assert "brave://extensions" in src or "chrome://extensions" in src

    root = tk.Tk()
    root.withdraw()
    try:
        cls = next((o for n, o in inspect.getmembers(settings_mod, inspect.isclass) if "settings" in n.lower()), None)
        assert cls is not None
        sv = call_with_signature(cls, master=root, parent=root, db_path=isolated_env.db_path, pipe_name=isolated_env.pipe_name)
        assert sv is not None
    finally:
        root.destroy()


# ---------------------------------------------------------------------------
# F12: Scope Guardrails (R5 Non-Goals) (T1-F12-01 .. T1-F12-06)
# ---------------------------------------------------------------------------


def _iter_product_source_files() -> list[Path]:
    files: list[Path] = []
    for folder in ("focusforge", "extension"):
        base = PROJECT_ROOT / folder
        if base.exists():
            for p in base.rglob("*"):
                if p.is_file() and p.suffix in {".py", ".js", ".html", ".css", ".json"}:
                    files.append(p)
    return files


def _python_docstring_lines(text: str) -> set[int]:
    """Return 1-based line numbers belonging to Python module/class/function docstrings."""
    doc_lines: set[int] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return doc_lines
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                start = first.lineno
                end = getattr(first, "end_lineno", first.lineno) or first.lineno
                doc_lines.update(range(start, end + 1))
    return doc_lines


def test_t1_f12_01_no_pomodoro_or_break_interval_feature() -> None:
    files = _iter_product_source_files()
    assert files, "Product source tree must exist for R5 verification"
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        doc_lines = _python_docstring_lines(text) if p.suffix == ".py" else set()
        for lineno, line in enumerate(text.splitlines(), 1):
            if lineno in doc_lines:
                continue
            stripped = line.strip()
            if stripped.startswith(("#", "//", "/*", "*")):
                continue
            low = stripped.lower()
            assert "pomodoro" not in low, f"Forbidden Pomodoro reference in {p}:{lineno}"
            assert "short_break" not in low and "long_break" not in low, f"Forbidden break interval in {p}:{lineno}"


def test_t1_f12_02_no_flexible_calendar_scheduling(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    tables = {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
    assert not any(k in t for t in tables for k in ("calendar", "schedule", "cron", "recurrence"))

    for p in _iter_product_source_files():
        if p.suffix == ".py":
            text = p.read_text(encoding="utf-8", errors="replace")
            assert not re.search(r"\bdef\s+.*(calendar|recurrence|cron_schedule)", text, re.IGNORECASE)


def test_t1_f12_03_no_usage_statistics_or_analytics(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    tables = {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
    assert not any(k in t for t in tables for k in ("analytic", "statistic", "usage_log", "telemetry"))

    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        for route in ("/stats", "/analytics", "/telemetry"):
            code, _, _ = http_request_json(isolated_env.port, "GET", route)
            assert code in (404, 405)
    finally:
        stop_server_adapter(srv)


def test_t1_f12_04_no_cloud_sync_user_accounts_or_saas(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    tables = {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
    assert not any(k in t for t in tables for k in ("user", "account", "oauth", "sync"))

    for p in _iter_product_source_files():
        text = p.read_text(encoding="utf-8", errors="replace")
        doc_lines = _python_docstring_lines(text) if p.suffix == ".py" else set()
        for lineno, line in enumerate(text.splitlines(), 1):
            if lineno in doc_lines:
                continue
            stripped = line.strip()
            if stripped.startswith(("#", "//", "/*", "*")):
                continue
            for url in re.findall(r"https?://[^\s'\"`>]+", stripped):
                if url.startswith(("http://127.0.0.1", "http://localhost", "http://dummy")):
                    continue
                if re.match(r"^https?://\{[A-Za-z0-9_.]*(host|api_host)[A-Za-z0-9_.]*\}", url, re.IGNORECASE):
                    continue
                raise AssertionError(f"Unexpected external URL in {p}:{lineno}: {url}")


def test_t1_f12_05_single_editable_default_profile(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        resp = send_ipc_command(isolated_env.pipe_name, {"cmd": "create_profile", "name": "Second"})
        assert resp["ok"] is False
    finally:
        stop_server_adapter(ipc_srv)


def test_t1_f12_06_offline_only_network_isolation(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        host = getattr(srv, "host", None) or getattr(srv, "server_address", ("127.0.0.1", 0))[0]
        assert host == "127.0.0.1"
    finally:
        stop_server_adapter(srv)

    manifest = json.loads((PROJECT_ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
    for hp in manifest.get("host_permissions", []):
        if hp.startswith("http"):
            assert hp.startswith("http://127.0.0.1:48921")
