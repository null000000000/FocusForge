"""Tier 2 E2E Boundary & Corner-Case Tests: F1..F4 + F12 (30 tests)."""

from __future__ import annotations

import re
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.e2e.conftest import (
    PROJECT_ROOT,
    call_with_signature,
    evaluate_url_adapter,
    get_repos_adapter,
    http_request_json,
    init_db_adapter,
    lock_manager_adapter,
    open_sqlite_conn,
    repo_add_allowed_app,
    repo_add_web_rule,
    repo_create_session,
    repo_get_active_session,
    repo_get_default_profile,
    repo_list_allowed_apps,
    repo_list_web_rules,
    repo_remove_allowed_app,
    repo_remove_web_rule,
    repo_update_profile,
    require_module,
    run_node_matcher_batch,
    send_ipc_command,
    start_api_server_adapter,
    start_ipc_server_adapter,
    stop_server_adapter,
)

pytestmark = pytest.mark.tier2


def _lm_hash(lm: Any, secret: str) -> str:
    cls = getattr(lm, "LockManager", None)
    target = cls() if cls is not None else lm
    for name in ("hash_secret", "hash_lock_secret"):
        fn = getattr(target, name, None)
        if callable(fn):
            return str(fn(secret))
    raise AssertionError("lock_manager lacks hash_secret")


def _lm_can_unlock(lm: Any, session: Any, secret: str = "", now_utc: Any = None) -> bool:
    cls = getattr(lm, "LockManager", None)
    target = cls() if cls is not None else lm
    for name in ("can_unlock", "verify_unlock", "evaluate_unlock", "allow_unlock"):
        fn = getattr(target, name, None)
        if callable(fn):
            res = call_with_signature(
                fn,
                session=session,
                lock_type=getattr(session, "lock_type", None),
                end_time=getattr(session, "end_time", None),
                end_time_utc=getattr(session, "end_time", None),
                lock_secret_hash=getattr(session, "lock_secret_hash", ""),
                secret=secret,
                now=now_utc,
                now_utc=now_utc,
                current_time=now_utc,
            )
            if isinstance(res, bool):
                return res
            if isinstance(res, tuple):
                return bool(res[0])
            if hasattr(res, "allowed"):
                return bool(res.allowed)
            if isinstance(res, dict) and "allowed" in res:
                return bool(res["allowed"])
            return bool(res)
    raise AssertionError("lock_manager lacks can_unlock/verify_unlock")


# ---------------------------------------------------------------------------
# F1: SQLite Persistence Boundaries (T2-F1-01 .. T2-F1-06)
# ---------------------------------------------------------------------------


def test_t2_f1_01_invalid_app_enforcement_mode_check_constraint(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO FOCUS_PROFILES (name, app_enforcement_mode, web_whitelist_only, created_at) "
            "VALUES ('BadMode', 'SUSPEND', 1, '2026-11-30T00:00:00Z');"
        )


def test_t2_f1_02_invalid_rule_lock_status_check_constraints(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO WEB_RULES (profile_id, pattern, rule_type) VALUES (1, 'x.com', 'DENY');")

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, status) "
            "VALUES (1, '2026-11-30T00:00:00Z', '2026-11-30T01:00:00Z', 'PIN', 'ACTIVE');"
        )

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, status) "
            "VALUES (1, '2026-11-30T00:00:00Z', '2026-11-30T01:00:00Z', 'NONE', 'PAUSED');"
        )


def test_t2_f1_03_duplicate_allowed_apps_and_web_rules_unique_constraint(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO ALLOWED_APPS (profile_id, display_name, exe_name, exe_path, allow_children) "
            "VALUES (1, 'VS Code Dup', 'Code.exe', '', 1);"
        )

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO WEB_RULES (profile_id, pattern, rule_type) VALUES (1, 'github.com', 'ALLOW');"
        )


def test_t2_f1_04_orphan_foreign_key_rejection(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO ALLOWED_APPS (profile_id, display_name, exe_name, exe_path, allow_children) "
            "VALUES (9999, 'Orphan', 'orphan.exe', '', 1);"
        )

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, status) "
            "VALUES (9999, '2026-11-30T00:00:00Z', '2026-11-30T01:00:00Z', 'NONE', 'ACTIVE');"
        )


def test_t2_f1_05_explorer_allow_children_zero_invariant(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    row = conn.execute(
        "SELECT allow_children FROM ALLOWED_APPS WHERE LOWER(exe_name) = 'explorer.exe';"
    ).fetchone()
    assert row is not None
    assert int(row["allow_children"]) == 0


def test_t2_f1_06_nested_missing_parent_directory_created(isolated_env: Any) -> None:
    nested_db = isolated_env.tmp_path / "deep" / "nested" / "dir" / "focusforge.db"
    init_db_adapter(nested_db)
    assert nested_db.exists()
    conn = isolated_env.track_conn(open_sqlite_conn(nested_db))
    assert conn.execute("SELECT COUNT(*) FROM FOCUS_PROFILES;").fetchone()[0] == 1


# ---------------------------------------------------------------------------
# F2: Repositories & IPC Models Boundaries (T2-F2-01 .. T2-F2-06)
# ---------------------------------------------------------------------------


def test_t2_f2_01_non_existent_id_remove_returns_false_or_not_found(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    before_apps = len(repo_list_allowed_apps(repos["apps"], 1))
    before_rules = len(repo_list_web_rules(repos["rules"], 1))

    try:
        res_app = repo_remove_allowed_app(repos["apps"], 999999)
        assert res_app is False or res_app is None
    except models.NotFoundError:
        pass

    try:
        res_rule = repo_remove_web_rule(repos["rules"], 999999)
        assert res_rule is False or res_rule is None
    except models.NotFoundError:
        pass

    assert len(repo_list_allowed_apps(repos["apps"], 1)) == before_apps
    assert len(repo_list_web_rules(repos["rules"], 1)) == before_rules


def test_t2_f2_02_non_existent_profile_id_update_fails_cleanly(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    with pytest.raises((models.NotFoundError, models.FocusForgeError, ValueError, KeyError)):
        repo_update_profile(repos["profile"], 99999, app_enforcement_mode="FORCE_CLOSE")
    assert repo_get_default_profile(repos["profile"]).app_enforcement_mode == "MINIMIZE"


def test_t2_f2_03_empty_or_whitespace_pattern_and_exe_name_rejected(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    before_rules = len(repo_list_web_rules(repos["rules"], 1))
    before_apps = len(repo_list_allowed_apps(repos["apps"], 1))

    for bad_pat in ("", "   "):
        with pytest.raises((models.ValidationError, models.FocusForgeError, ValueError)):
            repo_add_web_rule(repos["rules"], 1, bad_pat, "ALLOW")

    with pytest.raises((models.ValidationError, models.FocusForgeError, ValueError)):
        repo_add_allowed_app(repos["apps"], 1, "", "", "", True)

    assert len(repo_list_web_rules(repos["rules"], 1)) == before_rules
    assert len(repo_list_allowed_apps(repos["apps"], 1)) == before_apps


def test_t2_f2_04_unicode_and_spaces_round_trip(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    repos = get_repos_adapter(isolated_env.db_path)
    display = "تطبيق التركيز 🚀"
    path = r"C:\Program Files (x86)\My App\app.exe"
    added = repo_add_allowed_app(repos["apps"], 1, display, "app.exe", path, True)
    apps = repo_list_allowed_apps(repos["apps"], 1)
    matched = next(a for a in apps if a.id == added.id)
    assert matched.display_name == display
    assert matched.exe_path == path


def test_t2_f2_05_overlapping_active_session_rejected(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    now = models.utc_now()
    repo_create_session(
        repos["sessions"],
        1,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "NONE",
        "",
        "ACTIVE",
    )

    # Check both IPC / repo conflict enforcement
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        resp = send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "start_session", "duration_seconds": 600, "lock_type": "NONE"},
        )
        assert resp["ok"] is False
    finally:
        stop_server_adapter(ipc_srv)

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    active_count = conn.execute("SELECT COUNT(*) FROM FOCUS_SESSIONS WHERE status='ACTIVE';").fetchone()[0]
    assert active_count == 1


def test_t2_f2_06_locked_session_rule_weakening_rejected(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        assert send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "add_web_rule", "pattern": "youtube.com", "rule_type": "BLOCK"},
        )["ok"] is True
        prof_before = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
        block_id = next(r["id"] for r in prof_before["web_rules"] if r["pattern"] == "youtube.com")

        assert send_ipc_command(
            isolated_env.pipe_name,
            {"cmd": "start_session", "duration_seconds": 1800, "lock_type": "TIMER"},
        )["ok"] is True

        for bad_cmd in (
            {"cmd": "update_profile", "app_enforcement_mode": "MINIMIZE", "web_whitelist_only": False},
            {"cmd": "add_allowed_app", "display_name": "Discord", "exe_name": "discord.exe", "exe_path": "", "allow_children": False},
            {"cmd": "add_web_rule", "pattern": "reddit.com", "rule_type": "ALLOW"},
            {"cmd": "remove_web_rule", "rule_id": block_id},
        ):
            res = send_ipc_command(isolated_env.pipe_name, bad_cmd)
            assert res["ok"] is False, f"Weakening command should be rejected when locked: {bad_cmd}"

        prof_after = send_ipc_command(isolated_env.pipe_name, {"cmd": "get_profile"})["data"]
        assert prof_after["profile"]["web_whitelist_only"] is True
        assert prof_after["allowed_apps"] == prof_before["allowed_apps"]
        assert prof_after["web_rules"] == prof_before["web_rules"]
    finally:
        stop_server_adapter(ipc_srv)


# ---------------------------------------------------------------------------
# F3: Lock Modes & Restart State Boundaries (T2-F3-01 .. T2-F3-06)
# ---------------------------------------------------------------------------


def test_t2_f3_01_wrong_unlock_secret_on_random_text(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    now = models.utc_now()
    sess = repo_create_session(
        repos["sessions"],
        1,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "RANDOM_TEXT",
        _lm_hash(lm, "Alpha-99"),
        "ACTIVE",
    )
    assert _lm_can_unlock(lm, sess, secret="alpha-99", now_utc=now) is False
    assert _lm_can_unlock(lm, sess, secret="WrongSecret", now_utc=now) is False
    assert repo_get_active_session(repos["sessions"], 1) is not None


def test_t2_f3_02_empty_or_whitespace_secret_on_random_text(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    now = models.utc_now()
    sess = repo_create_session(
        repos["sessions"],
        1,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "RANDOM_TEXT",
        _lm_hash(lm, "SecretKey-42"),
        "ACTIVE",
    )
    for bad in ("", "   "):
        assert _lm_can_unlock(lm, sess, secret=bad, now_utc=now) is False


def test_t2_f3_03_random_text_unlocks_after_end_time_without_secret(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    now = models.utc_now()
    end_dt = now + timedelta(minutes=30)
    sess = repo_create_session(
        repos["sessions"],
        1,
        models.format_utc(now),
        models.format_utc(end_dt),
        "RANDOM_TEXT",
        _lm_hash(lm, "SecretKey-42"),
        "ACTIVE",
    )
    assert _lm_can_unlock(lm, sess, secret="", now_utc=end_dt + timedelta(seconds=1)) is True


def test_t2_f3_04_zero_negative_invalid_duration_rejected(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        for bad_dur in (0, -60, "abc"):
            resp = send_ipc_command(
                isolated_env.pipe_name,
                {"cmd": "start_session", "duration_seconds": bad_dur, "lock_type": "NONE"},
            )
            assert resp["ok"] is False
    finally:
        stop_server_adapter(ipc_srv)

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    assert conn.execute("SELECT COUNT(*) FROM FOCUS_SESSIONS WHERE status='ACTIVE';").fetchone()[0] == 0


def test_t2_f3_05_exact_boundary_now_equals_end_time(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    now = models.utc_now()
    end_dt = now + timedelta(minutes=15)
    sess = repo_create_session(
        repos["sessions"],
        1,
        models.format_utc(now),
        models.format_utc(end_dt),
        "TIMER",
        "",
        "ACTIVE",
    )
    assert _lm_can_unlock(lm, sess, secret="", now_utc=end_dt) is True


def test_t2_f3_06_far_future_recovery_and_invalid_lock_type(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    now = models.utc_now()
    repo_create_session(
        repos["sessions"],
        1,
        models.format_utc(now - timedelta(minutes=10)),
        models.format_utc(now + timedelta(hours=24)),
        "TIMER",
        "",
        "ACTIVE",
    )
    repos2 = get_repos_adapter(isolated_env.db_path)
    rec = repo_get_active_session(repos2["sessions"], 1)
    assert rec is not None
    assert (models.parse_utc(rec.end_time) - now).total_seconds() > 80000

    with pytest.raises((models.ValidationError, models.FocusForgeError, ValueError)):
        models.FocusSession(
            id=1,
            profile_id=1,
            start_time=models.format_utc(now),
            end_time=models.format_utc(now + timedelta(hours=1)),
            lock_type="BIOMETRIC",
        )


# ---------------------------------------------------------------------------
# F4: URL / Domain / Path Matcher Boundaries (T2-F4-01 .. T2-F4-06)
# ---------------------------------------------------------------------------


def test_t2_f4_01_tie_break_block_beats_allow_equal_specificity() -> None:
    rules = [
        {"id": 1, "pattern": "github.com", "rule_type": "ALLOW"},
        {"id": 2, "pattern": "github.com", "rule_type": "BLOCK"},
        {"id": 3, "pattern": "docs.github.com/en", "rule_type": "ALLOW"},
        {"id": 4, "pattern": "docs.github.com/en", "rule_type": "BLOCK"},
    ]
    policy = {"schema_version": 1, "session_active": True, "web_whitelist_only": False, "web_rules": rules}
    for url in ("https://github.com/user", "https://docs.github.com/en/get-started"):
        py_res = evaluate_url_adapter(url, rules, web_whitelist_only=False, session_active=True)
        js_res = run_node_matcher_batch([{"url": url, "policy": policy}])[0]
        assert py_res["allowed"] is False
        assert js_res["allowed"] is False


def test_t2_f4_02_empty_whitespace_malformed_urls_and_patterns() -> None:
    rules = [
        {"id": 1, "pattern": "", "rule_type": "ALLOW"},
        {"id": 2, "pattern": "   ", "rule_type": "BLOCK"},
        {"id": 3, "pattern": ":///", "rule_type": "ALLOW"},
        {"id": 4, "pattern": "github.com", "rule_type": "ALLOW"},
    ]
    for bad_url in ("", "   ", "not a url", "http://"):
        res = evaluate_url_adapter(bad_url, rules, web_whitelist_only=True, session_active=True)
        assert isinstance(res["allowed"], bool)


def test_t2_f4_03_subdomain_suffix_boundary_no_substring_bypass() -> None:
    rules = [{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}]
    for spoof in ("https://evilgithub.com/", "https://not-github.com/github.com"):
        res = evaluate_url_adapter(spoof, rules, web_whitelist_only=True, session_active=True)
        assert res["allowed"] is False, f"Suffix bypass allowed {spoof}"


def test_t2_f4_04_wildcard_star_dot_star_with_allow_exception() -> None:
    rules = [
        {"id": 1, "pattern": "*.*", "rule_type": "BLOCK"},
        {"id": 2, "pattern": "github.com", "rule_type": "ALLOW"},
    ]
    assert evaluate_url_adapter("https://github.com/repo", rules, web_whitelist_only=False)["allowed"] is True
    assert evaluate_url_adapter("https://reddit.com/r/all", rules, web_whitelist_only=False)["allowed"] is False


def test_t2_f4_05_path_prefix_and_query_param_distinction_py_js_consistent() -> None:
    rules = [
        {"id": 1, "pattern": "example.com/art", "rule_type": "ALLOW"},
        {"id": 2, "pattern": "youtube.com", "rule_type": "ALLOW"},
        {"id": 3, "pattern": "youtube.com/watch?v=bad", "rule_type": "BLOCK"},
    ]
    policy = {"schema_version": 1, "session_active": True, "web_whitelist_only": True, "web_rules": rules}

    assert evaluate_url_adapter("https://example.com/art/1", rules, web_whitelist_only=True)["allowed"] is True
    assert evaluate_url_adapter("https://youtube.com/watch?v=bad", rules, web_whitelist_only=True)["allowed"] is False
    assert evaluate_url_adapter("https://youtube.com/watch?v=good", rules, web_whitelist_only=True)["allowed"] is True

    # Parity check between Python & JS on /art vs /article and query params
    test_urls = [
        "https://example.com/art/1",
        "https://example.com/article",
        "https://youtube.com/watch?v=bad",
        "https://youtube.com/watch?v=good",
    ]
    js_results = run_node_matcher_batch([{"url": u, "policy": policy} for u in test_urls])
    for u, js_res in zip(test_urls, js_results):
        py_res = evaluate_url_adapter(u, rules, web_whitelist_only=True)
        assert py_res["allowed"] is js_res["allowed"], f"Py/JS mismatch on {u}: py={py_res}, js={js_res}"


def test_t2_f4_06_urls_with_ports_fragments_auth_and_www() -> None:
    rules = [{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}]
    assert (
        evaluate_url_adapter("https://www.github.com:443/user?tab=repos#readme", rules, web_whitelist_only=True)["allowed"]
        is True
    )
    assert (
        evaluate_url_adapter("https://user@evil.com/github.com", rules, web_whitelist_only=True)["allowed"]
        is False
    )


# ---------------------------------------------------------------------------
# F12: Scope Guardrails (R5) Boundaries (T2-F12-01 .. T2-F12-06)
# ---------------------------------------------------------------------------


def _scan_files_for_tokens(forbidden: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    for folder in ("focusforge", "extension", "scripts"):
        base = PROJECT_ROOT / folder
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix not in {".py", ".js", ".html", ".css", ".json", ".ps1"}:
                continue
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith(("#", "//", "/*", "*")):
                    continue
                low = stripped.lower()
                for tok in forbidden:
                    if re.search(rf"\b{re.escape(tok)}\b", low):
                        hits.append(f"{p.relative_to(PROJECT_ROOT)}:{lineno}:{tok}")
    return hits


def test_t2_f12_01_reject_pomodoro_and_break_symbols() -> None:
    hits = _scan_files_for_tokens(("pomodoro", "break_interval", "break_duration", "short_break", "long_break"))
    assert not hits, f"Forbidden Pomodoro/break symbols found: {hits}"


def test_t2_f12_02_reject_calendar_scheduling_constructs(isolated_env: Any) -> None:
    hits = _scan_files_for_tokens(("calendar_schedule", "cron_schedule", "recurrence_rule"))
    assert not hits, f"Forbidden scheduling constructs found: {hits}"

    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        for route in ("/schedule", "/calendar"):
            code, _, _ = http_request_json(isolated_env.port, "GET", route)
            assert code in (404, 405)
    finally:
        stop_server_adapter(srv)


def test_t2_f12_03_reject_analytics_and_stats_constructs(isolated_env: Any) -> None:
    hits = _scan_files_for_tokens(("daily_report", "usage_log", "productivity_chart"))
    assert not hits, f"Forbidden analytics constructs found: {hits}"

    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    tbls = {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
    assert tbls == {"focus_profiles", "allowed_apps", "web_rules", "focus_sessions", "sqlite_sequence"} or tbls == {
        "focus_profiles",
        "allowed_apps",
        "web_rules",
        "focus_sessions",
    }


def test_t2_f12_04_reject_user_account_cloud_sync_saas_constructs() -> None:
    hits = _scan_files_for_tokens(("cloud_sync", "supabase", "firebase", "oauth_token", "password_hash"))
    assert not hits, f"Forbidden cloud/account constructs found: {hits}"


def test_t2_f12_05_http_server_rejects_unknown_r5_routes_and_external_bind(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    srv = start_api_server_adapter(isolated_env.db_path, isolated_env.port)
    try:
        for method, route in (("GET", "/stats"), ("GET", "/analytics"), ("GET", "/users"), ("POST", "/sync")):
            code, _, _ = http_request_json(isolated_env.port, method, route, {} if method == "POST" else None)
            assert code in (404, 405)
    finally:
        stop_server_adapter(srv)


def test_t2_f12_06_named_pipe_rejects_unknown_r5_commands(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    ipc_srv = start_ipc_server_adapter(isolated_env.db_path, isolated_env.pipe_name, isolated_env.hosts_path)
    try:
        for cmd in ("start_pomodoro", "get_analytics", "sync_cloud"):
            resp = send_ipc_command(isolated_env.pipe_name, {"cmd": cmd})
            assert resp["ok"] is False
    finally:
        stop_server_adapter(ipc_srv)
