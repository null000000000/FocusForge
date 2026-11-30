"""Tier 4 E2E Real-World Application Scenario Tests (7 full workflows: T4-01..T4-07)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from typing import Any

import pytest

from tests.e2e.conftest import (
    PROJECT_ROOT,
    call_with_signature,
    create_app_enforcer,
    http_request_json,
    open_sqlite_conn,
    parse_ps1_ast,
    require_module,
    run_node_matcher_batch,
    send_ipc_command,
    spawn_isolated_daemon,
)

pytestmark = pytest.mark.tier4


def _run_app_check(
    allowed_apps: list[dict[str, Any]],
    windows: list[dict[str, Any]],
    procs: dict[int, dict[str, Any]],
    mode: str,
    self_pids: set[int] | None = None,
) -> dict[str, list[int]]:
    minimized: list[int] = []
    killed: list[int] = []
    enforcer = create_app_enforcer(
        allowed_apps=allowed_apps,
        app_enforcement_mode=mode,
        window_enumerator=lambda: list(windows),
        process_lookup=lambda pid: procs.get(pid),
        process_map=procs,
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
                processes=procs,
                process_map=procs,
                minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
                kill_fn=lambda pid: killed.append(pid) or True,
            )
            return {"minimized": minimized, "killed": killed}
    raise AssertionError("AppEnforcer lacks enforce_once/enforce")


def test_t4_01_deep_work_coding_session(isolated_env: Any, managed_processes: Any) -> None:
    models = require_module("focusforge.core.models")
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)

    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 10800, "lock_type": "TIMER"},
    )
    assert started["ok"] is True

    # App enforcement simulation against seeded Default Deep Work profile
    prof_data = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
    procs = {
        1: {"pid": 1, "ppid": 0, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 1.0},
        10: {"pid": 10, "ppid": 1, "name": "Code.exe", "exe": r"C:\Apps\Code.exe", "create_time": 2.0},
        11: {"pid": 11, "ppid": 10, "name": "powershell.exe", "exe": r"C:\Windows\powershell.exe", "create_time": 3.0},
        12: {"pid": 12, "ppid": 11, "name": "pytest.exe", "exe": r"C:\Py\pytest.exe", "create_time": 4.0},
        20: {"pid": 20, "ppid": 1, "name": "discord.exe", "exe": r"C:\Users\u\discord.exe", "create_time": 5.0},
    }
    windows = [
        {"hwnd": 101, "pid": 12, "title": "pytest", "visible": True, "minimized": False},
        {"hwnd": 202, "pid": 20, "title": "Discord", "visible": True, "minimized": False},
    ]
    app_res = _run_app_check(prof_data["allowed_apps"], windows, procs, mode="MINIMIZE")
    assert app_res["minimized"] == [202]
    assert app_res["killed"] == []

    # Extension polls /policy, sends /heartbeat, evaluates coding URLs vs YouTube
    http_request_json(
        isolated_env.port,
        "POST",
        "/heartbeat",
        {"extension_id": "coding-ext", "version": "0.1.0", "browser": "Brave", "timestamp_utc": models.format_utc(models.utc_now())},
    )
    _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
    verdicts = run_node_matcher_batch([
        {"url": "https://github.com/org/repo", "policy": policy},
        {"url": "https://docs.github.com/en/get-started", "policy": policy},
        {"url": "https://www.youtube.com/watch?v=123", "policy": policy},
    ])
    assert [v["allowed"] for v in verdicts] == [True, True, False]

    # Early unlock rejected; service remains running independently
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": ""})["ok"] is False
    time.sleep(0.5)
    _, _, status = http_request_json(isolated_env.port, "GET", "/status")
    assert status["service_running"] is True and status["session_active"] is True


def test_t4_02_security_lab_ctf_study_session(isolated_env: Any, managed_processes: Any) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)

    for pat, rtype in (
        ("github.com/trending", "BLOCK"),
        ("academy.hackthebox.com/module/", "ALLOW"),
        ("reddit.com", "BLOCK"),
    ):
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": pat, "rule_type": rtype})["ok"] is True

    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 3600, "lock_type": "TIMER"})["ok"] is True
    time.sleep(0.4)

    prof = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
    procs = {
        1: {"pid": 1, "ppid": 0, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 1.0},
        30: {"pid": 30, "ppid": 1, "name": "Obsidian.exe", "exe": r"C:\Apps\Obsidian.exe", "create_time": 2.0},
        31: {"pid": 31, "ppid": 30, "name": "pandoc.exe", "exe": r"C:\Tools\pandoc.exe", "create_time": 3.0},
        40: {"pid": 40, "ppid": 1, "name": "steam.exe", "exe": r"C:\Games\steam.exe", "create_time": 4.0},
    }
    windows = [
        {"hwnd": 301, "pid": 31, "title": "Exporter", "visible": True, "minimized": False},
        {"hwnd": 401, "pid": 40, "title": "Steam", "visible": True, "minimized": False},
    ]
    app_res = _run_app_check(prof["allowed_apps"], windows, procs, mode="MINIMIZE")
    assert app_res["minimized"] == [401]

    _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
    verdicts = run_node_matcher_batch([
        {"url": "https://academy.hackthebox.com/module/123", "policy": policy},
        {"url": "https://portswigger.net/web-security", "policy": policy},
        {"url": "https://github.com/trending", "policy": policy},
        {"url": "https://www.reddit.com/r/all", "policy": policy},
    ])
    assert [v["allowed"] for v in verdicts] == [True, True, False, False]
    hosts_text = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "127.0.0.1 reddit.com" in hosts_text and "# FocusForge-Managed" in hosts_text


def test_t4_03_strict_lockdown_bypass_resistance_and_unlock(isolated_env: Any, managed_processes: Any) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "update_profile", "app_enforcement_mode": "FORCE_CLOSE", "web_whitelist_only": True},
    )["ok"] is True

    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 7200, "lock_type": "RANDOM_TEXT"},
    )
    assert started["ok"] is True
    secret = started["generated_secret"]

    # 5 IPC bypass attempts + 1 HTTP /unlock attempt
    for cmd in (
        {"cmd": "update_profile", "app_enforcement_mode": "FORCE_CLOSE", "web_whitelist_only": False},
        {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "ALLOW"},
        {"cmd": "add_allowed_app", "display_name": "Discord", "exe_name": "discord.exe", "exe_path": "", "allow_children": False},
        {"cmd": "unlock_session", "secret": ""},
        {"cmd": "unlock_session", "secret": "wrong-secret"},
    ):
        assert send_ipc_command(isolated_env.pipe_name, cmd)["ok"] is False

    code, _, _ = http_request_json(isolated_env.port, "POST", "/unlock", {"secret": secret})
    assert code in (404, 405)

    # FORCE_CLOSE enforcement protects critical Windows + self PIDs
    self_pid = os.getpid()
    prof = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
    procs = {
        50: {"pid": 50, "ppid": 1, "name": "notepad.exe", "exe": r"C:\Windows\notepad.exe", "create_time": 1.0},
        51: {"pid": 51, "ppid": 4, "name": "dwm.exe", "exe": r"C:\Windows\System32\dwm.exe", "create_time": 1.0},
        52: {"pid": 52, "ppid": 4, "name": "csrss.exe", "exe": r"C:\Windows\System32\csrss.exe", "create_time": 1.0},
        self_pid: {"pid": self_pid, "ppid": 4, "name": "python.exe", "exe": sys.executable, "create_time": 1.0},
    }
    windows = [
        {"hwnd": 500, "pid": 50, "title": "Notepad", "visible": True, "minimized": False},
        {"hwnd": 501, "pid": 51, "title": "DWM", "visible": True, "minimized": False},
        {"hwnd": 502, "pid": 52, "title": "CSRSS", "visible": True, "minimized": False},
        {"hwnd": 503, "pid": self_pid, "title": "FocusForge", "visible": True, "minimized": False},
    ]
    app_res = _run_app_check(prof["allowed_apps"], windows, procs, mode="FORCE_CLOSE", self_pids={self_pid})
    assert app_res["killed"] == [50]

    # Exact generated_secret unlocks cleanly
    unlocked = send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": secret})
    assert unlocked["ok"] is True and unlocked["data"]["session_active"] is False


def test_t4_04_non_admin_fallback_resilience_and_ui_smoke(
    isolated_env: Any, managed_processes: Any, readonly_hosts_factory: Any
) -> None:
    models = require_module("focusforge.core.models")
    with readonly_hosts_factory(isolated_env.hosts_path):
        spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "twitter.com", "rule_type": "BLOCK"})["ok"] is True
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"})["ok"] is True

        http_request_json(
            isolated_env.port,
            "POST",
            "/heartbeat",
            {"extension_id": "nonadmin-ext", "version": "0.1.0", "browser": "Chrome", "timestamp_utc": models.format_utc(models.utc_now())},
        )
        time.sleep(0.35)
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        assert st["hosts_status"] == "UNAVAILABLE_NO_ADMIN"
        assert st["session_active"] is True
        assert st["extension_connected"] is True

        _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
        verdicts = run_node_matcher_batch([
            {"url": "https://twitter.com/home", "policy": policy},
            {"url": "https://github.com/torvalds/linux", "policy": policy},
        ])
        assert [v["allowed"] for v in verdicts] == [False, True]

        smoke = subprocess.run(
            [sys.executable, "-m", "focusforge.ui.app", "--smoke-test"],
            cwd=str(PROJECT_ROOT),
            env=isolated_env.env_dict(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert smoke.returncode == 0, smoke.stderr


def test_t4_05_mid_session_simulated_service_restart_recovery(
    isolated_env: Any, managed_processes: Any
) -> None:
    d1 = spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "tiktok.com", "rule_type": "BLOCK"})["ok"] is True
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 3600, "lock_type": "RANDOM_TEXT"},
    )
    sid = started["data"]["session_id"]
    end_utc = started["data"]["end_time_utc"]
    secret = started["generated_secret"]

    time.sleep(0.35)
    assert "tiktok.com" in isolated_env.hosts_path.read_text(encoding="utf-8")

    d1.kill()
    d1.wait(timeout=5.0)
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    isolated_env.pipe_name = isolated_env.pipe_name + "_reboot"
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    time.sleep(0.4)

    _, _, st = http_request_json(isolated_env.port, "GET", "/status")
    assert st["session_active"] is True
    assert st["session_id"] == sid
    assert st["end_time_utc"] == end_utc
    assert "tiktok.com" in isolated_env.hosts_path.read_text(encoding="utf-8")

    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": "wrong"})["ok"] is False
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": secret})["ok"] is True
    time.sleep(0.35)
    assert "# FocusForge-Managed" not in isolated_env.hosts_path.read_text(encoding="utf-8")


def test_t4_06_tamper_detection_and_clean_timer_completion(
    isolated_env: Any, managed_processes: Any
) -> None:
    models = require_module("focusforge.core.models")
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=120, heartbeat_timeout_s=0.6)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "facebook.com", "rule_type": "BLOCK"})["ok"] is True
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 4, "lock_type": "TIMER"},
    )
    sid = started["data"]["session_id"]

    # (a) Hosts tamper healed
    time.sleep(0.3)
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    deadline = time.monotonic() + 2.5
    while time.monotonic() < deadline and "facebook.com" not in isolated_env.hosts_path.read_text(encoding="utf-8"):
        time.sleep(0.1)
    assert "facebook.com" in isolated_env.hosts_path.read_text(encoding="utf-8")

    # (b) Stale heartbeat warning -> (c) fresh heartbeat clears
    time.sleep(0.8)
    _, _, stale_st = http_request_json(isolated_env.port, "GET", "/status")
    if stale_st["session_active"]:
        assert stale_st["extension_connected"] is False
        assert len(stale_st["tamper_warnings"]) > 0
        http_request_json(
            isolated_env.port,
            "POST",
            "/heartbeat",
            {"extension_id": "e", "version": "0.1.0", "browser": "Brave", "timestamp_utc": models.format_utc(models.utc_now())},
        )
        _, _, fresh_st = http_request_json(isolated_env.port, "GET", "/status")
        assert fresh_st["extension_connected"] is True

    # (d) Wait for natural expiry
    end_deadline = time.monotonic() + 6.0
    while time.monotonic() < end_deadline:
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        if not st["session_active"]:
            break
        time.sleep(0.15)

    hosts_after = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in hosts_after
    assert "# FocusForge-Managed" not in hosts_after
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    assert conn.execute("SELECT status FROM FOCUS_SESSIONS WHERE id=?;", (sid,)).fetchone()["status"] == "COMPLETED"


def test_t4_07_full_toolchain_and_script_readiness_verification(isolated_env: Any) -> None:
    # 1. All 4 PowerShell scripts AST valid
    for name in ("start_daemon.ps1", "start_ui.ps1", "register_service.ps1", "unregister_service.ps1"):
        parsed = parse_ps1_ast(PROJECT_ROOT / "scripts" / name)
        assert parsed["errorCount"] == 0, f"{name} AST error: {parsed['errors']}"

    # 2. Extension MV3 + CSP + Node tests
    ext_dir = PROJECT_ROOT / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    blocked_html = (ext_dir / "blocked.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", blocked_html, re.IGNORECASE)

    ext_test_file = PROJECT_ROOT / "tests" / "unit" / "extension.test.mjs"
    if ext_test_file.exists():
        node_run = subprocess.run(
            ["node", "--test", str(ext_test_file)],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            shell=False,
            timeout=20,
        )
        assert node_run.returncode == 0, f"node --test failed:\n{node_run.stdout}\n{node_run.stderr}"
    else:
        res = run_node_matcher_batch([
            {
                "url": "https://github.com/org/repo",
                "policy": {"session_active": True, "web_whitelist_only": True, "web_rules": [{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}]},
            }
        ])
        assert res[0]["allowed"] is True

    # 3. UI non-destructive smoke test
    smoke = subprocess.run(
        [sys.executable, "-m", "focusforge.ui.app", "--smoke-test"],
        cwd=str(PROJECT_ROOT),
        env=isolated_env.env_dict(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert smoke.returncode == 0, smoke.stderr

    # 4. R5 non-goals static audit across product source
    for folder in ("focusforge", "extension"):
        for p in (PROJECT_ROOT / folder).rglob("*"):
            if p.is_file() and p.suffix in {".py", ".js", ".html"}:
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.strip().startswith(("#", "//")):
                        continue
                    assert "pomodoro" not in line.lower()
