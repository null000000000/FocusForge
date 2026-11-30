"""Unit and integration tests for ipc.py, api_server.py, tamper_guard.py, and daemon.py."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import threading
import time
import urllib.error
import urllib.request
import uuid

import pytest

from focusforge.core.database import Database
from focusforge.core.models import PolicySnapshot, SessionStatus, WebRule, format_utc
from focusforge.core.repositories import ProfileRepository, SessionRepository, WebRuleRepository
from focusforge.service.api_server import LocalApiServer
from focusforge.service.app_enforcer import AppEnforcer
from focusforge.service.daemon import DaemonAlreadyRunningError, FocusForgeDaemon, main as daemon_main
from focusforge.service.hosts_enforcer import HostsEnforcer
from focusforge.service.ipc import (
    IPCClient,
    IPCCommandDispatcher,
    IPCConnectionError,
    IPCServer,
    send_ipc_request,
)
from focusforge.service.tamper_guard import TamperGuard


def _unique_pipe_name() -> str:
    return rf"\\.\pipe\FocusForgeUnitTest_{os.getpid()}_{uuid.uuid4().hex}"


def _unique_mutex_name() -> str:
    return rf"Local\FocusForgeUnitMutex_{os.getpid()}_{uuid.uuid4().hex}"


def _http_request(url: str, *, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        return err.code, json.loads(raw) if raw else {}


def test_ipc_server_all_commands_chunking_concurrency_and_fast_stop(tmp_path: Path) -> None:
    db = Database(tmp_path / "focusforge.db")
    db.initialize(seed=True)
    db_lock = threading.Lock()
    policy_events: list[str] = []

    def _status_provider() -> SessionStatus:
        with db_lock:
            p = ProfileRepository(db).get_default()
            s = SessionRepository(db).get_active()
        return SessionStatus(
            service_running=True,
            service_pid=os.getpid(),
            is_elevated=False,
            session_active=s is not None,
            session_id=s.id if s else None,
            status="ACTIVE" if s else "INACTIVE",
            start_time_utc=s.start_time if s else None,
            end_time_utc=s.end_time if s else None,
            remaining_seconds=60 if s else 0,
            lock_type=s.lock_type if s else "NONE",
            app_enforcement_mode=p.app_enforcement_mode,
            web_whitelist_only=p.web_whitelist_only,
            hosts_status="INACTIVE",
            extension_connected=False,
            last_extension_heartbeat_utc=None,
            tamper_warnings=[],
        )

    pipe_name = _unique_pipe_name()
    dispatcher = IPCCommandDispatcher(
        db=db,
        db_lock=db_lock,
        status_provider=_status_provider,
        on_policy_change=policy_events.append,
    )

    with pytest.raises(IPCConnectionError):
        IPCClient(pipe_name=pipe_name, timeout_seconds=0.5).request({"cmd": "get_status"})

    with IPCServer(dispatcher, pipe_name=pipe_name, max_workers=4) as srv:
        assert srv.is_running is True

        # 1. get_status & get_profile
        r_status = send_ipc_request({"cmd": "get_status"}, pipe_name=pipe_name)
        assert r_status["ok"] is True
        assert r_status["data"]["service_running"] is True

        r_prof = send_ipc_request({"cmd": "get_profile"}, pipe_name=pipe_name)
        assert r_prof["ok"] is True
        assert len(r_prof["data"]["allowed_apps"]) >= 7
        assert len(r_prof["data"]["web_rules"]) >= 7

        # 2. Large (>20KB) roundtrip exercising ERROR_MORE_DATA on both read & write
        big_pattern = "a" * 20000 + ".example.com"
        r_big = send_ipc_request(
            {"cmd": "add_web_rule", "pattern": big_pattern, "rule_type": "BLOCK"},
            pipe_name=pipe_name,
        )
        assert r_big["ok"] is True
        big_rule_id = r_big["data"]["id"]
        r_prof_big = send_ipc_request({"cmd": "get_profile"}, pipe_name=pipe_name)
        assert any(r["pattern"] == big_pattern for r in r_prof_big["data"]["web_rules"])

        # 3. add/remove allowed app & update_profile
        r_app = send_ipc_request(
            {"cmd": "add_allowed_app", "display_name": "Notepad", "exe_name": "notepad.exe"},
            pipe_name=pipe_name,
        )
        assert r_app["ok"] is True
        app_id = r_app["data"]["id"]

        r_upd = send_ipc_request(
            {"cmd": "update_profile", "app_enforcement_mode": "FORCE_CLOSE", "web_whitelist_only": True},
            pipe_name=pipe_name,
        )
        assert r_upd["ok"] is True
        assert r_upd["data"]["app_enforcement_mode"] == "FORCE_CLOSE"

        # 4. start_session with RANDOM_TEXT and verify lock guards
        r_start = send_ipc_request(
            {"cmd": "start_session", "duration_seconds": 300, "lock_type": "RANDOM_TEXT"},
            pipe_name=pipe_name,
        )
        assert r_start["ok"] is True
        secret = r_start["generated_secret"]
        assert isinstance(secret, str) and len(secret) >= 24

        # Duplicate start -> ActiveSessionExistsError
        r_dup = send_ipc_request(
            {"cmd": "start_session", "duration_seconds": 60, "lock_type": "NONE"},
            pipe_name=pipe_name,
        )
        assert r_dup["ok"] is False
        assert r_dup["error_type"] == "ActiveSessionExistsError"

        # Weakening profile / adding ALLOW / removing BLOCK / adding app -> LockViolationError
        assert (
            send_ipc_request(
                {"cmd": "update_profile", "app_enforcement_mode": "MINIMIZE"},
                pipe_name=pipe_name,
            )["error_type"]
            == "LockViolationError"
        )
        assert (
            send_ipc_request(
                {"cmd": "add_allowed_app", "display_name": "Calc", "exe_name": "calc.exe"},
                pipe_name=pipe_name,
            )["error_type"]
            == "LockViolationError"
        )
        assert (
            send_ipc_request(
                {"cmd": "add_web_rule", "pattern": "news.ycombinator.com", "rule_type": "ALLOW"},
                pipe_name=pipe_name,
            )["error_type"]
            == "LockViolationError"
        )
        assert (
            send_ipc_request(
                {"cmd": "remove_web_rule", "rule_id": big_rule_id},
                pipe_name=pipe_name,
            )["error_type"]
            == "LockViolationError"
        )

        # Wrong unlock secret -> LockViolationError
        assert (
            send_ipc_request({"cmd": "unlock_session", "secret": "wrong"}, pipe_name=pipe_name)[
                "error_type"
            ]
            == "LockViolationError"
        )

        # Concurrent get_status/get_profile requests
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(
                pool.map(
                    lambda i: send_ipc_request(
                        {"cmd": "get_status" if i % 2 == 0 else "get_profile"},
                        pipe_name=pipe_name,
                    ),
                    range(12),
                )
            )
        assert all(r["ok"] is True for r in results)

        # Correct unlock secret -> UNLOCKED
        r_unlock = send_ipc_request({"cmd": "unlock_session", "secret": secret}, pipe_name=pipe_name)
        assert r_unlock["ok"] is True
        assert r_unlock["session_status"] == "UNLOCKED"

        # Clean up rules/apps after unlock
        assert (
            send_ipc_request({"cmd": "remove_web_rule", "rule_id": big_rule_id}, pipe_name=pipe_name)[
                "ok"
            ]
            is True
        )
        assert (
            send_ipc_request({"cmd": "remove_allowed_app", "app_id": app_id}, pipe_name=pipe_name)[
                "ok"
            ]
            is True
        )

        # Validation error on unknown command & missing entity
        assert send_ipc_request({"cmd": "nonexistent"}, pipe_name=pipe_name)["error_type"] == "ValidationError"
        assert (
            send_ipc_request({"cmd": "remove_web_rule", "rule_id": 999999}, pipe_name=pipe_name)[
                "error_type"
            ]
            == "NotFoundError"
        )

        t0 = time.monotonic()
        srv.stop()
        assert time.monotonic() - t0 < 1.5
        assert srv.is_running is False
    assert "session_started" in policy_events and "session_ended" in policy_events


def test_local_api_server_endpoints_security_boundaries_and_errors() -> None:
    heartbeats: list[dict] = []
    snapshot = PolicySnapshot(
        schema_version=1,
        generated_at_utc="2026-11-30T05:00:00Z",
        session_active=True,
        session_id=7,
        session_end_time_utc="2026-11-30T08:00:00Z",
        remaining_seconds=10800,
        lock_type="TIMER",
        profile_id=1,
        profile_name="Default Deep Work",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        web_rules=[{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}],
    )
    status = SessionStatus(
        service_running=True,
        service_pid=os.getpid(),
        is_elevated=False,
        session_active=True,
        session_id=7,
        status="ACTIVE",
        start_time_utc="2026-11-30T05:00:00Z",
        end_time_utc="2026-11-30T08:00:00Z",
        remaining_seconds=10800,
        lock_type="TIMER",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        hosts_status="UNAVAILABLE_NO_ADMIN",
        extension_connected=True,
        last_extension_heartbeat_utc="2026-11-30T05:00:00Z",
        tamper_warnings=[],
    )

    with LocalApiServer(
        policy_provider=lambda: snapshot,
        status_provider=lambda: status,
        on_heartbeat=heartbeats.append,
        port=0,
    ) as api:
        c_pol, d_pol = _http_request(f"{api.base_url}/policy")
        assert c_pol == 200
        assert set(d_pol.keys()) == {
            "schema_version",
            "generated_at_utc",
            "session_active",
            "session_id",
            "session_end_time_utc",
            "remaining_seconds",
            "lock_type",
            "profile_id",
            "profile_name",
            "app_enforcement_mode",
            "web_whitelist_only",
            "web_rules",
        }
        assert "lock_secret_hash" not in d_pol

        c_stat, d_stat = _http_request(f"{api.base_url}/status")
        assert c_stat == 200
        assert set(d_stat.keys()) == {
            "service_running",
            "service_pid",
            "is_elevated",
            "session_active",
            "session_id",
            "status",
            "start_time_utc",
            "end_time_utc",
            "remaining_seconds",
            "lock_type",
            "app_enforcement_mode",
            "web_whitelist_only",
            "hosts_status",
            "extension_connected",
            "last_extension_heartbeat_utc",
            "tamper_warnings",
        }

        c_hb, d_hb = _http_request(
            f"{api.base_url}/heartbeat",
            method="POST",
            body=json.dumps({"extension_id": "abc", "version": "0.1.0", "browser": "Brave"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert c_hb == 200
        assert d_hb["ok"] is True
        assert d_hb["session_active"] is True
        assert len(heartbeats) == 1

        # Disallowed paths & wrong methods
        assert _http_request(f"{api.base_url}/unlock", method="POST", body=b"{}")[0] == 404
        assert _http_request(f"{api.base_url}/unknown")[0] == 404
        assert _http_request(f"{api.base_url}/policy", method="POST", body=b"{}")[0] == 405
        assert _http_request(f"{api.base_url}/heartbeat", method="GET")[0] == 405

        # Malformed / oversized heartbeat payloads
        assert (
            _http_request(
                f"{api.base_url}/heartbeat",
                method="POST",
                body=b"{not-json",
                headers={"Content-Type": "application/json"},
            )[0]
            == 400
        )
        assert (
            _http_request(
                f"{api.base_url}/heartbeat",
                method="POST",
                body=b"[1,2,3]",
                headers={"Content-Type": "application/json"},
            )[0]
            == 400
        )
        assert (
            _http_request(
                f"{api.base_url}/heartbeat",
                method="POST",
                body=b"x" * 70000,
                headers={"Content-Type": "application/json"},
            )[0]
            == 413
        )

        # Verify 413 sets Connection: close so HTTP/1.1 keep-alive clients do not desync
        conn = http.client.HTTPConnection(api.host, api.port, timeout=3)
        try:
            conn.request(
                "POST",
                "/heartbeat",
                body=b"x" * 70000,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            assert resp.status == 413
            assert resp.getheader("Connection", "").lower() == "close"
        finally:
            conn.close()


def test_tamper_guard_recovery_hosts_restore_and_heartbeat_staleness(tmp_path: Path) -> None:
    db = Database(tmp_path / "focusforge.db")
    db.initialize(seed=True)
    db_lock = threading.Lock()
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    current_time = [datetime(2026, 11, 30, 6, 0, 0, tzinfo=timezone.utc)]
    running_procs = [set()]

    hosts_enforcer = HostsEnforcer(hosts_path=hosts_file, backup_dir=tmp_path)
    guard = TamperGuard(
        db=db,
        db_lock=db_lock,
        hosts_enforcer=hosts_enforcer,
        heartbeat_timeout_seconds=15.0,
        process_names_fn=lambda: set(running_procs[0]),
        now_fn=lambda: current_time[0],
    )

    profiles = ProfileRepository(db)
    rules_repo = WebRuleRepository(db)
    sessions = SessionRepository(db)
    profile = profiles.get_default()
    rules_repo.add(profile.id, "youtube.com", "BLOCK")

    # 1. Unexpired active session recovery reapplies hosts
    session, _ = sessions.start_session(
        profile.id, duration_seconds=600, lock_type="TIMER", now=current_time[0]
    )
    rec = guard.recover_on_startup()
    assert rec.session_resumed is True
    assert rec.session_id == session.id
    assert rec.hosts_status == "APPLIED"
    assert "127.0.0.1 youtube.com" in hosts_file.read_text(encoding="utf-8")

    # 2. Tampering with hosts during active session is detected and restored
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    rules = rules_repo.list_by_profile(profile.id)
    step1 = guard.evaluate_step(session, profile, rules)
    assert any("HOSTS_TAMPER_RESTORED" in w for w in step1.tamper_warnings)
    assert "127.0.0.1 youtube.com" in hosts_file.read_text(encoding="utf-8")

    # 3. No browser running -> no EXTENSION_HEARTBEAT_STALE warning
    step2 = guard.evaluate_step(session, profile, rules)
    assert step2.tamper_warnings == []

    # 4. Browser running without heartbeat -> EXTENSION_HEARTBEAT_STALE
    running_procs[0] = {"brave.exe"}
    step3 = guard.evaluate_step(session, profile, rules)
    assert any("EXTENSION_HEARTBEAT_STALE" in w for w in step3.tamper_warnings)

    # 5. Record heartbeat -> connected, warning clears; advance past timeout -> stale again
    guard.record_heartbeat({"browser": "Brave"})
    step4 = guard.evaluate_step(session, profile, rules)
    assert step4.extension_connected is True
    assert step4.tamper_warnings == []

    current_time[0] = current_time[0] + timedelta(seconds=30)
    step5 = guard.evaluate_step(session, profile, rules)
    assert step5.extension_connected is False
    assert any("EXTENSION_HEARTBEAT_STALE" in w for w in step5.tamper_warnings)

    # 6. Expired session startup recovery completes session & strips hosts
    current_time[0] = current_time[0] + timedelta(seconds=1000)
    rec2 = guard.recover_on_startup()
    assert rec2.session_resumed is False
    assert rec2.expired_reconciled == 1
    assert rec2.hosts_status == "INACTIVE"
    assert "youtube.com" not in hosts_file.read_text(encoding="utf-8")


def test_tamper_guard_does_not_warn_on_unprivileged_hosts(tmp_path: Path) -> None:
    class _UnprivHosts:
        status = "UNAVAILABLE_NO_ADMIN"

        def apply(self, _rules):
            return {"status": "UNAVAILABLE_NO_ADMIN"}

        def verify_and_restore(self, _rules):
            return {"status": "UNAVAILABLE_NO_ADMIN", "tampered": False, "restored": False}

        def remove(self):
            return {"status": "UNAVAILABLE_NO_ADMIN"}

    db = Database(tmp_path / "focusforge.db")
    db.initialize(seed=True)
    db_lock = threading.Lock()
    now = datetime(2026, 11, 30, 6, 0, 0, tzinfo=timezone.utc)
    profile = ProfileRepository(db).get_default()
    session, _ = SessionRepository(db).start_session(profile.id, 600, "TIMER", now=now)

    guard = TamperGuard(
        db=db,
        db_lock=db_lock,
        hosts_enforcer=_UnprivHosts(),  # type: ignore[arg-type]
        process_names_fn=set,
        now_fn=lambda: now,
    )
    state = guard.evaluate_step(session, profile, [WebRule(1, profile.id, "youtube.com", "BLOCK")])
    assert state.hosts_status == "UNAVAILABLE_NO_ADMIN"
    assert state.tamper_warnings == []


def test_daemon_mutex_restart_preservation_and_cli_once(tmp_path: Path) -> None:
    db_path = tmp_path / "focusforge.db"
    hosts_path = tmp_path / "hosts"
    hosts_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    pipe_name = _unique_pipe_name()
    mutex_name = _unique_mutex_name()

    minimized: list[int] = []
    app_enforcer = AppEnforcer(
        window_enumerator=lambda: [{"hwnd": 55, "pid": 9001, "visible": True, "minimized": False}],
        process_map={9001: {"pid": 9001, "ppid": 1, "name": "discord.exe", "exe": "", "create_time": 1.0}},
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
    )

    d1 = FocusForgeDaemon(
        db_path=db_path,
        hosts_path=hosts_path,
        api_port=0,
        pipe_name=pipe_name,
        mutex_name=mutex_name,
        poll_interval_seconds=0.5,
        app_enforcer=app_enforcer,
        process_names_fn=set,
    )
    d1.start()
    try:
        # Duplicate daemon with same mutex must fail immediately
        d2 = FocusForgeDaemon(
            db_path=db_path,
            hosts_path=hosts_path,
            api_port=0,
            pipe_name=_unique_pipe_name(),
            mutex_name=mutex_name,
        )
        with pytest.raises(DaemonAlreadyRunningError):
            d2.start()

        # Start TIMER session via IPC
        assert (
            send_ipc_request(
                {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"},
                pipe_name=pipe_name,
            )["ok"]
            is True
        )
        res = send_ipc_request(
            {"cmd": "start_session", "duration_seconds": 600, "lock_type": "TIMER"},
            pipe_name=pipe_name,
        )
        assert res["ok"] is True
        assert res["data"]["session_active"] is True

        tick_res = d1.run_once()
        assert tick_res["session_active"] is True
        assert 55 in minimized

        # HTTP /policy reflects active session
        code, pol = _http_request(f"http://127.0.0.1:{d1.api_port}/policy")
        assert code == 200
        assert pol["session_active"] is True
        assert pol["lock_type"] == "TIMER"
    finally:
        d1.stop()

    # Stopping daemon MUST NOT unlock active session or strip active hosts!
    assert "127.0.0.1 youtube.com" in hosts_path.read_text(encoding="utf-8")
    check_db = Database(db_path)
    assert SessionRepository(check_db).get_active() is not None

    # CLI --once mode works cleanly and resumes active session
    rc = daemon_main(
        [
            "--db-path",
            str(db_path),
            "--hosts-path",
            str(hosts_path),
            "--api-port",
            "0",
            "--pipe-name",
            _unique_pipe_name(),
            "--mutex-name",
            _unique_mutex_name(),
            "--once",
        ]
    )
    assert rc == 0
    assert "127.0.0.1 youtube.com" in hosts_path.read_text(encoding="utf-8")


def test_ipc_start_session_and_add_block_rule_create_clean_backup_without_false_tamper(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "data"
    hosts_path = tmp_path / "hosts"
    original_hosts = "127.0.0.1 localhost\n"
    hosts_path.write_text(original_hosts, encoding="utf-8")
    pipe_name = _unique_pipe_name()

    daemon = FocusForgeDaemon(
        data_dir=data_dir,
        hosts_path=hosts_path,
        api_port=0,
        pipe_name=pipe_name,
        mutex_name=_unique_mutex_name(),
        poll_interval_seconds=60.0,
        process_names_fn=set,
    )
    daemon.start()
    try:
        r_rule = send_ipc_request(
            {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"},
            pipe_name=pipe_name,
        )
        assert r_rule["ok"] is True

        r_start = send_ipc_request(
            {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
            pipe_name=pipe_name,
        )
        assert r_start["ok"] is True
        assert r_start["data"]["session_active"] is True
        assert r_start["data"]["hosts_status"] == "APPLIED"
        assert r_start["data"]["tamper_warnings"] == []

        backup_path = data_dir / "hosts.focusforge.bak"
        assert backup_path.exists()
        backup_text = backup_path.read_text(encoding="utf-8")
        assert backup_text == original_hosts
        assert "# FocusForge-Managed" not in backup_text

        hosts_text = hosts_path.read_text(encoding="utf-8")
        assert "127.0.0.1 youtube.com # FocusForge-Managed" in hosts_text

        r_status1 = send_ipc_request({"cmd": "get_status"}, pipe_name=pipe_name)
        assert r_status1["ok"] is True
        assert r_status1["data"]["tamper_warnings"] == []

        # Adding a BLOCK rule while session is active updates hosts cleanly with zero false warnings
        r_rule2 = send_ipc_request(
            {"cmd": "add_web_rule", "pattern": "reddit.com", "rule_type": "BLOCK"},
            pipe_name=pipe_name,
        )
        assert r_rule2["ok"] is True
        hosts_text2 = hosts_path.read_text(encoding="utf-8")
        assert "127.0.0.1 youtube.com # FocusForge-Managed" in hosts_text2
        assert "127.0.0.1 reddit.com # FocusForge-Managed" in hosts_text2

        r_status2 = send_ipc_request({"cmd": "get_status"}, pipe_name=pipe_name)
        assert r_status2["ok"] is True
        assert r_status2["data"]["tamper_warnings"] == []

        # Unlocking clears hosts and tamper warnings cleanly
        r_unlock = send_ipc_request({"cmd": "unlock_session"}, pipe_name=pipe_name)
        assert r_unlock["ok"] is True
        assert r_unlock["data"]["hosts_status"] == "INACTIVE"
        assert r_unlock["data"]["tamper_warnings"] == []
        assert "# FocusForge-Managed" not in hosts_path.read_text(encoding="utf-8")
    finally:
        daemon.stop()
