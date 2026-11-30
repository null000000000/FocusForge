"""Tier 3 E2E Cross-Feature Pairwise Combination Tests (14 tests: T3-01..T3-14)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from typing import Any

import pytest

from tests.e2e.conftest import (
    PROJECT_ROOT,
    call_with_signature,
    create_app_enforcer,
    evaluate_url_adapter,
    http_request_json,
    init_db_adapter,
    open_sqlite_conn,
    parse_ps1_ast,
    require_module,
    run_node_matcher_batch,
    run_node_script,
    send_ipc_command,
    spawn_isolated_daemon,
    start_api_server_adapter,
    start_ipc_server_adapter,
    stop_server_adapter,
)

pytestmark = pytest.mark.tier3


def _eval_app_cycle(
    allowed_apps: list[dict[str, Any]],
    windows: list[dict[str, Any]],
    procs: dict[int, dict[str, Any]],
    mode: str,
    self_pids: set[int] | None = None,
    uwp_child_map: dict[int, int] | None = None,
) -> dict[str, list[int]]:
    minimized: list[int] = []
    killed: list[int] = []
    enforcer = create_app_enforcer(
        allowed_apps=allowed_apps,
        app_enforcement_mode=mode,
        window_enumerator=lambda: list(windows),
        process_lookup=lambda pid: procs.get(pid),
        process_map=procs,
        uwp_child_resolver=lambda hwnd, host_pid: (uwp_child_map or {}).get(hwnd, host_pid),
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


def test_t3_01_ipc_session_start_to_db_policy_and_js_matcher(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 3600, "lock_type": "TIMER"},
    )
    assert started["ok"] is True

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    row = conn.execute("SELECT status, lock_type FROM FOCUS_SESSIONS WHERE status='ACTIVE';").fetchone()
    assert row is not None and row["lock_type"] == "TIMER"

    code, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
    assert code == 200 and policy["session_active"] is True

    js_res = run_node_matcher_batch([
        {"url": "https://github.com/org/repo", "policy": policy},
        {"url": "https://www.youtube.com/watch?v=123", "policy": policy},
    ])
    assert js_res[0]["allowed"] is True
    assert js_res[1]["allowed"] is False


def test_t3_02_live_rule_mutation_propagates_to_policy_and_matcher_js(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "add_web_rule", "pattern": "github.com/trending", "rule_type": "BLOCK"},
    )["ok"] is True
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "add_web_rule", "pattern": "arxiv.org", "rule_type": "ALLOW"},
    )["ok"] is True
    assert send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
    )["ok"] is True

    _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
    js_res = run_node_matcher_batch([
        {"url": "https://arxiv.org/abs/2401.00001", "policy": policy},
        {"url": "https://github.com/trending", "policy": policy},
        {"url": "https://github.com/torvalds/linux", "policy": policy},
    ])
    assert js_res[0]["allowed"] is True
    assert js_res[1]["allowed"] is False
    assert js_res[2]["allowed"] is True


def test_t3_03_session_start_hosts_apply_timer_expiry_clean_removal(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=120)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "reddit.com", "rule_type": "BLOCK"})["ok"] is True
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "x.com", "rule_type": "BLOCK"})["ok"] is True
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 2, "lock_type": "TIMER"})["ok"] is True

    time.sleep(0.4)
    _, _, active_st = http_request_json(isolated_env.port, "GET", "/status")
    assert active_st["hosts_status"] == "APPLIED"
    hosts_mid = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "reddit.com" in hosts_mid and "x.com" in hosts_mid and "# FocusForge-Managed" in hosts_mid

    deadline = time.monotonic() + 6.0
    expired_st = None
    while time.monotonic() < deadline:
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        if st["session_active"] is False:
            expired_st = st
            break
        time.sleep(0.15)
    assert expired_st is not None
    assert expired_st["hosts_status"] == "INACTIVE"
    hosts_end = isolated_env.hosts_path.read_text(encoding="utf-8")
    assert "# FocusForge-Managed" not in hosts_end
    assert "127.0.0.1 localhost" in hosts_end


def test_t3_04_locked_session_guards_and_random_text_unlock_lifecycle(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"})["ok"] is True
    prof = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
    yt_id = next(r["id"] for r in prof["web_rules"] if r["pattern"] == "youtube.com")

    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 3600, "lock_type": "RANDOM_TEXT"},
    )
    assert started["ok"] is True
    secret = started.get("generated_secret")
    assert isinstance(secret, str) and len(secret) >= 8

    for cmd in (
        {"cmd": "update_profile", "app_enforcement_mode": "MINIMIZE", "web_whitelist_only": False},
        {"cmd": "add_allowed_app", "display_name": "Steam", "exe_name": "steam.exe", "exe_path": "", "allow_children": False},
        {"cmd": "add_web_rule", "pattern": "x.com", "rule_type": "ALLOW"},
        {"cmd": "remove_web_rule", "rule_id": yt_id},
        {"cmd": "unlock_session", "secret": "definitely-wrong"},
    ):
        assert send_ipc_command(isolated_env.pipe_name, cmd)["ok"] is False

    # Strengthening rule addition
    send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "x.com", "rule_type": "BLOCK"})

    unlocked = send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": secret})
    assert unlocked["ok"] is True
    assert unlocked["data"]["session_active"] is False


def test_t3_05_simulated_service_restart_recovery_mid_session(
    isolated_env: Any, managed_processes: Any
) -> None:
    d1 = spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"})["ok"] is True
    started = send_ipc_command(
        isolated_env.pipe_name,
        {"cmd": "start_session", "duration_seconds": 3600, "lock_type": "TIMER"},
    )
    sid = started["data"]["session_id"]

    d1.kill()
    d1.wait(timeout=5.0)
    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    isolated_env.pipe_name = isolated_env.pipe_name + "_d2"
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
    time.sleep(0.4)
    _, _, st = http_request_json(isolated_env.port, "GET", "/status")
    assert st["session_active"] is True
    assert st["session_id"] == sid
    assert "youtube.com" in isolated_env.hosts_path.read_text(encoding="utf-8")


def test_t3_06_app_enforcer_tree_minimize_vs_force_close_switch(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    allowed = [
        {"exe_name": "Code.exe", "exe_path": "", "allow_children": True},
        {"exe_name": "explorer.exe", "exe_path": "", "allow_children": False},
    ]
    procs = {
        1: {"pid": 1, "ppid": 0, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 1.0},
        10: {"pid": 10, "ppid": 1, "name": "Code.exe", "exe": r"C:\Apps\Code.exe", "create_time": 2.0},
        11: {"pid": 11, "ppid": 10, "name": "python.exe", "exe": r"C:\Py\python.exe", "create_time": 3.0},
        20: {"pid": 20, "ppid": 1, "name": "discord.exe", "exe": r"C:\Apps\discord.exe", "create_time": 4.0},
        21: {"pid": 21, "ppid": 1, "name": "notepad.exe", "exe": r"C:\Windows\notepad.exe", "create_time": 5.0},
    }
    windows = [
        {"hwnd": 111, "pid": 11, "title": "Python", "visible": True, "minimized": False},
        {"hwnd": 220, "pid": 20, "title": "Discord", "visible": True, "minimized": False},
        {"hwnd": 221, "pid": 21, "title": "Notepad", "visible": True, "minimized": False},
    ]

    res_min = _eval_app_cycle(allowed, windows, procs, mode="MINIMIZE")
    assert set(res_min["minimized"]) == {220, 221}
    assert res_min["killed"] == []

    res_fc = _eval_app_cycle(allowed, windows, procs, mode="FORCE_CLOSE")
    assert set(res_fc["killed"]) == {20, 21}
    assert 1 not in res_fc["killed"] and 11 not in res_fc["killed"]


def test_t3_07_uwp_and_critical_pid_protection_in_force_close() -> None:
    import os

    self_pid = os.getpid()
    allowed = [{"exe_name": "Obsidian.exe", "exe_path": "", "allow_children": True}]
    procs = {
        50: {"pid": 50, "ppid": 1, "name": "ApplicationFrameHost.exe", "exe": r"C:\Windows\System32\ApplicationFrameHost.exe", "create_time": 1.0},
        51: {"pid": 51, "ppid": 50, "name": "CalculatorApp.exe", "exe": r"C:\WindowsApps\CalculatorApp.exe", "create_time": 2.0},
        52: {"pid": 52, "ppid": 50, "name": "Obsidian.exe", "exe": r"C:\Apps\Obsidian.exe", "create_time": 3.0},
        60: {"pid": 60, "ppid": 4, "name": "dwm.exe", "exe": r"C:\Windows\System32\dwm.exe", "create_time": 1.0},
        61: {"pid": 61, "ppid": 4, "name": "lsass.exe", "exe": r"C:\Windows\System32\lsass.exe", "create_time": 1.0},
        self_pid: {"pid": self_pid, "ppid": 4, "name": "python.exe", "exe": sys.executable, "create_time": 1.0},
    }
    windows = [
        {"hwnd": 501, "pid": 50, "child_pid": 51, "title": "Calc", "visible": True, "minimized": False},
        {"hwnd": 502, "pid": 50, "child_pid": 52, "title": "Obsidian", "visible": True, "minimized": False},
        {"hwnd": 600, "pid": 60, "title": "DWM", "visible": True, "minimized": False},
        {"hwnd": 601, "pid": 61, "title": "LSASS", "visible": True, "minimized": False},
        {"hwnd": 999, "pid": self_pid, "title": "Self", "visible": True, "minimized": False},
    ]
    res = _eval_app_cycle(
        allowed,
        windows,
        procs,
        mode="FORCE_CLOSE",
        self_pids={self_pid},
        uwp_child_map={501: 51, 502: 52},
    )
    assert res["killed"] == [51]


def test_t3_08_non_admin_hosts_fallback_with_extension_and_daemon_continuity(
    isolated_env: Any, managed_processes: Any, readonly_hosts_factory: Any
) -> None:
    models = require_module("focusforge.core.models")
    with readonly_hosts_factory(isolated_env.hosts_path):
        spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150)
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"})["ok"] is True
        assert send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"})["ok"] is True

        http_request_json(
            isolated_env.port,
            "POST",
            "/heartbeat",
            {"extension_id": "e1", "version": "0.1.0", "browser": "Brave", "timestamp_utc": models.format_utc(models.utc_now())},
        )
        time.sleep(0.3)
        code, _, st = http_request_json(isolated_env.port, "GET", "/status")
        assert code == 200
        assert st["hosts_status"] == "UNAVAILABLE_NO_ADMIN"
        assert st["session_active"] is True
        assert st["extension_connected"] is True

        pcode, _, pol = http_request_json(isolated_env.port, "GET", "/policy")
        assert pcode == 200 and pol["session_active"] is True


def test_t3_09_extension_heartbeat_staleness_and_recovery(
    isolated_env: Any, managed_processes: Any
) -> None:
    models = require_module("focusforge.core.models")
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=150, heartbeat_timeout_s=0.6)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"})["ok"] is True

    http_request_json(
        isolated_env.port,
        "POST",
        "/heartbeat",
        {"extension_id": "e1", "version": "0.1.0", "browser": "Brave", "timestamp_utc": models.format_utc(models.utc_now())},
    )

    deadline = time.monotonic() + 3.0
    went_stale = False
    while time.monotonic() < deadline:
        _, _, st = http_request_json(isolated_env.port, "GET", "/status")
        if st["extension_connected"] is False and len(st["tamper_warnings"]) > 0:
            went_stale = True
            break
        time.sleep(0.15)
    assert went_stale is True

    http_request_json(
        isolated_env.port,
        "POST",
        "/heartbeat",
        {"extension_id": "e1", "version": "0.1.0", "browser": "Brave", "timestamp_utc": models.format_utc(models.utc_now())},
    )
    _, _, recovered = http_request_json(isolated_env.port, "GET", "/status")
    assert recovered["extension_connected"] is True
    assert recovered["last_extension_heartbeat_utc"] is not None
    assert not any("heartbeat" in w.lower() for w in recovered["tamper_warnings"])


def test_t3_10_daemon_offline_extension_background_js_fail_closed_cache(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    from datetime import timedelta
    from tests.e2e.conftest import get_repos_adapter, repo_create_session, repo_get_default_profile

    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])
    now = models.utc_now()
    repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "TIMER",
        "",
        "ACTIVE",
    )

    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    code, _, live_policy = http_request_json(isolated_env.port, "GET", "/policy")
    assert code == 200 and live_policy["session_active"] is True
    stop_server_adapter(srv)

    # Now LocalApiServer is offline; background.js receives live_policy in storage cache and handles navigation offline
    bg_path = PROJECT_ROOT / "extension" / "background.js"
    harness = r"""
const bg = require(process.argv[1]);
const cached = JSON.parse(process.argv[2]);

const storageData = {
  [bg.STORAGE_KEYS.POLICY]: cached,
  [bg.STORAGE_KEYS.LAST_SYNC_MS]: Date.now() - 10000,
};
const redirected = [];

const chromeApi = {
  runtime: {
    id: 'ext',
    getURL: (p) => `chrome-extension://ext/${p.replace(/^\/+/, '')}`,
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
      set: async (o) => Object.assign(storageData, o),
    },
  },
  webNavigation: { onBeforeNavigate: { addListener: () => {} } },
  tabs: {
    onUpdated: { addListener: () => {} },
    query: async () => [],
    update: async (id, o) => redirected.push({ id, url: o.url }),
  },
};

const fetchFn = async () => { throw new Error('ECONNREFUSED'); };

(async () => {
  const controller = bg.createExtensionController({ chromeApi, fetchFn });
  try {
    await controller.handleNavigation(10, 'https://reddit.com/r/all', 0);
    await controller.handleNavigation(11, 'https://github.com/torvalds/linux', 0);
    process.stdout.write(JSON.stringify(redirected));
  } finally {
    controller.stopPolling();
  }
})();
"""
    res = run_node_script(harness, args=[str(bg_path), json.dumps(live_policy)])
    assert res.returncode == 0, res.stderr
    redirected = json.loads(res.stdout)
    assert any(r["id"] == 10 and "blocked.html" in r["url"] for r in redirected)
    assert not any(r["id"] == 11 for r in redirected)


def test_t3_11_python_db_api_js_matcher_15_url_full_parity(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    from datetime import timedelta
    from tests.e2e.conftest import get_repos_adapter, repo_add_web_rule, repo_create_session, repo_get_default_profile

    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])
    for pat, rtype in (
        ("*.docs.org", "ALLOW"),
        ("github.com/trending", "BLOCK"),
        ("youtube.com/watch?v=1", "ALLOW"),
    ):
        repo_add_web_rule(repos["rules"], profile.id, pat, rtype)
    now = models.utc_now()
    repo_create_session(repos["sessions"], profile.id, models.format_utc(now), models.format_utc(now + timedelta(hours=1)), "NONE", "", "ACTIVE")

    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        _, _, policy = http_request_json(isolated_env.port, "GET", "/policy")
    finally:
        stop_server_adapter(srv)

    urls = [
        "https://github.com/user/repo",
        "https://www.github.com/user/repo",
        "https://github.com/trending",
        "https://github.com/trending?since=daily",
        "https://docs.github.com/en",
        "https://api.docs.org/v1",
        "https://docs.org/",
        "https://youtube.com/watch?v=1",
        "https://youtube.com/watch?v=2",
        "https://reddit.com/r/netsec",
        "https://portswigger.net/web-security",
        "https://academy.hackthebox.com/module/1",
        "https://evilgithub.com/",
        "http://127.0.0.1:48921/policy",
        "about:blank",
    ]
    js_results = run_node_matcher_batch([{"url": u, "policy": policy} for u in urls])
    for u, js_r in zip(urls, js_results):
        py_r = evaluate_url_adapter(u, policy["web_rules"], web_whitelist_only=policy["web_whitelist_only"], session_active=True)
        assert py_r["allowed"] is js_r["allowed"], f"Parity mismatch for {u}: py={py_r} vs js={js_r}"


def test_t3_12_ui_smoke_test_with_live_isolated_daemon_and_db(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=200)
    _, _, before = http_request_json(isolated_env.port, "GET", "/status")

    proc = subprocess.run(
        [sys.executable, "-m", "focusforge.ui.app", "--smoke-test"],
        cwd=str(PROJECT_ROOT),
        env=isolated_env.env_dict(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr

    _, _, after = http_request_json(isolated_env.port, "GET", "/status")
    assert after["session_active"] == before["session_active"] is False


def test_t3_13_hosts_tamper_healed_repeatedly_until_random_text_unlock(
    isolated_env: Any, managed_processes: Any
) -> None:
    spawn_isolated_daemon(isolated_env, managed_processes, poll_interval_ms=120)
    assert send_ipc_command(isolated_env.pipe_name, {"cmd": "add_web_rule", "pattern": "twitch.tv", "rule_type": "BLOCK"})["ok"] is True
    started = send_ipc_command(isolated_env.pipe_name, {"cmd": "start_session", "duration_seconds": 600, "lock_type": "RANDOM_TEXT"})
    secret = started["generated_secret"]

    time.sleep(0.4)
    assert "twitch.tv" in isolated_env.hosts_path.read_text(encoding="utf-8")

    isolated_env.hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and "twitch.tv" not in isolated_env.hosts_path.read_text(encoding="utf-8"):
        time.sleep(0.1)
    assert "twitch.tv" in isolated_env.hosts_path.read_text(encoding="utf-8")

    unlocked = send_ipc_command(isolated_env.pipe_name, {"cmd": "unlock_session", "secret": secret})
    assert unlocked["ok"] is True
    time.sleep(0.4)
    assert "twitch.tv" not in isolated_env.hosts_path.read_text(encoding="utf-8")


def test_t3_14_scripts_ast_and_r5_runtime_rejection(isolated_env: Any) -> None:
    for name in ("start_daemon.ps1", "start_ui.ps1", "register_service.ps1", "unregister_service.ps1"):
        parsed = parse_ps1_ast(PROJECT_ROOT / "scripts" / name)
        assert parsed["errorCount"] == 0

    init_db_adapter(isolated_env.db_path)
    api_srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        for route in ("/stats", "/pomodoro", "/sync"):
            code, _, _ = http_request_json(isolated_env.port, "GET", route)
            assert code in (404, 405)
        for cmd in ("start_pomodoro", "get_analytics", "sync_cloud"):
            assert send_ipc_command(isolated_env.pipe_name, {"cmd": cmd})["ok"] is False
    finally:
        stop_server_adapter(ipc_srv)
        stop_server_adapter(api_srv)
