"""Tier 1 E2E Feature Coverage Tests: F1 (SQLite), F2 (Repos & Models), F3 (Locks & Recovery), F4 (Web Matcher).

Covers 24 test cases: T1-F1-01..06, T1-F2-01..06, T1-F3-01..06, T1-F4-01..06.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from typing import Any

import pytest

from tests.e2e.conftest import (
    call_with_signature,
    evaluate_url_adapter,
    get_repos_adapter,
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
    repo_update_session_status,
    require_module,
)

pytestmark = pytest.mark.tier1


def _lock_generate_and_hash(lm: Any, secret: str | None = None) -> tuple[str, str]:
    cls = getattr(lm, "LockManager", None)
    target = cls() if cls is not None else lm

    gen_fn = None
    for name in (
        "generate_random_challenge",
        "generate_random_lock_text",
        "generate_random_secret",
        "generate_secret",
        "generate_lock_secret",
        "create_random_secret",
    ):
        cand = getattr(target, name, None)
        if callable(cand):
            gen_fn = cand
            break

    hash_fn = None
    for name in ("hash_secret", "hash_lock_secret"):
        cand = getattr(target, name, None)
        if callable(cand):
            hash_fn = cand
            break

    if secret is None:
        assert callable(gen_fn), "lock_manager lacks generate_random_secret/generate_secret"
        secret = str(gen_fn())
    assert callable(hash_fn), "lock_manager lacks hash_secret"
    secret_hash = str(hash_fn(secret))
    return secret, secret_hash


def _lock_verify_secret(lm: Any, secret: str, secret_hash: str) -> bool:
    cls = getattr(lm, "LockManager", None)
    target = cls() if cls is not None else lm
    for name in ("verify_secret", "verify_lock_secret", "check_secret"):
        fn = getattr(target, name, None)
        if callable(fn):
            return bool(fn(secret, secret_hash))
    raise AssertionError("lock_manager lacks verify_secret")


def _lock_can_unlock(lm: Any, session: Any, secret: str = "", now_utc: Any = None) -> bool:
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
# F1: SQLite Persistence (T1-F1-01 .. T1-F1-06)
# ---------------------------------------------------------------------------


def test_t1_f1_01_fresh_db_schema_creation_and_wal_mode(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    assert isolated_env.db_path.exists()

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    foreign_keys = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
    assert str(journal_mode).lower() == "wal"
    assert int(foreign_keys) == 1

    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
    }
    expected_tables = {"FOCUS_PROFILES", "ALLOWED_APPS", "WEB_RULES", "FOCUS_SESSIONS"}
    assert expected_tables.issubset(tables)

    expected_cols = {
        "FOCUS_PROFILES": {"id", "name", "app_enforcement_mode", "web_whitelist_only", "created_at"},
        "ALLOWED_APPS": {"id", "profile_id", "display_name", "exe_name", "exe_path", "allow_children"},
        "WEB_RULES": {"id", "profile_id", "pattern", "rule_type"},
        "FOCUS_SESSIONS": {"id", "profile_id", "start_time", "end_time", "lock_type", "lock_secret_hash", "status"},
    }
    for tbl, cols in expected_cols.items():
        actual_cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl});").fetchall()}
        assert cols.issubset(actual_cols), f"Table {tbl} missing columns: {cols - actual_cols}"


def test_t1_f1_02_default_profile_and_allowed_apps_seeding(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    profiles = conn.execute("SELECT * FROM FOCUS_PROFILES;").fetchall()
    assert len(profiles) == 1
    p = profiles[0]
    assert p["name"] == "Default Deep Work"
    assert p["app_enforcement_mode"] == "MINIMIZE"
    assert int(p["web_whitelist_only"]) == 1

    apps = conn.execute("SELECT exe_name, allow_children FROM ALLOWED_APPS;").fetchall()
    app_map = {row["exe_name"].lower(): int(row["allow_children"]) for row in apps}
    for expected_child_true in (
        "code.exe",
        "antigravity.exe",
        "obsidian.exe",
        "brave.exe",
        "chrome.exe",
        "msedge.exe",
    ):
        assert app_map.get(expected_child_true) == 1, f"Missing or wrong allow_children for {expected_child_true}"
    assert app_map.get("explorer.exe") == 0


def test_t1_f1_03_default_web_rules_and_zero_sessions_seeding(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    rules = conn.execute("SELECT pattern, rule_type FROM WEB_RULES;").fetchall()
    rule_pairs = {(r["pattern"].lower(), r["rule_type"]) for r in rules}
    expected_domains = (
        "github.com",
        "docs.github.com",
        "developer.mozilla.org",
        "stackoverflow.com",
        "portswigger.net",
        "academy.hackthebox.com",
        "tryhackme.com",
    )
    for dom in expected_domains:
        assert (dom, "ALLOW") in rule_pairs

    sessions = conn.execute("SELECT COUNT(*) FROM FOCUS_SESSIONS;").fetchone()[0]
    assert int(sessions) == 0


def test_t1_f1_04_idempotent_reinitialization(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    profile_id = conn.execute("SELECT id FROM FOCUS_PROFILES LIMIT 1;").fetchone()[0]
    conn.execute(
        "INSERT INTO WEB_RULES (profile_id, pattern, rule_type) VALUES (?, 'youtube.com', 'BLOCK');",
        (profile_id,),
    )
    conn.commit()
    before_rules = conn.execute("SELECT COUNT(*) FROM WEB_RULES;").fetchone()[0]
    before_apps = conn.execute("SELECT COUNT(*) FROM ALLOWED_APPS;").fetchone()[0]

    init_db_adapter(isolated_env.db_path)

    after_profiles = conn.execute("SELECT COUNT(*) FROM FOCUS_PROFILES;").fetchone()[0]
    after_rules = conn.execute("SELECT COUNT(*) FROM WEB_RULES;").fetchone()[0]
    after_apps = conn.execute("SELECT COUNT(*) FROM ALLOWED_APPS;").fetchone()[0]
    yt = conn.execute(
        "SELECT COUNT(*) FROM WEB_RULES WHERE pattern='youtube.com' AND rule_type='BLOCK';"
    ).fetchone()[0]

    assert int(after_profiles) == 1
    assert int(after_rules) == int(before_rules)
    assert int(after_apps) == int(before_apps)
    assert int(yt) == 1


def test_t1_f1_05_foreign_key_on_delete_cascade(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    models = require_module("focusforge.core.models")
    now = models.utc_now()
    conn.execute(
        "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, lock_secret_hash, status) "
        "VALUES (1, ?, ?, 'NONE', '', 'ACTIVE');",
        (models.format_utc(now), models.format_utc(now + timedelta(hours=1))),
    )
    conn.commit()

    conn.execute("DELETE FROM FOCUS_PROFILES WHERE id = 1;")
    conn.commit()

    assert conn.execute("SELECT COUNT(*) FROM ALLOWED_APPS;").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM WEB_RULES;").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM FOCUS_SESSIONS;").fetchone()[0] == 0


def test_t1_f1_06_concurrent_wal_read_write_safety(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    conn_a = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    conn_b = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))

    now = models.utc_now()
    conn_a.execute(
        "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, lock_secret_hash, status) "
        "VALUES (1, ?, ?, 'TIMER', '', 'ACTIVE');",
        (models.format_utc(now), models.format_utc(now + timedelta(minutes=30))),
    )
    conn_a.commit()

    row = conn_b.execute("SELECT status, lock_type FROM FOCUS_SESSIONS WHERE status='ACTIVE';").fetchone()
    assert row is not None
    assert row["status"] == "ACTIVE"
    assert row["lock_type"] == "TIMER"


# ---------------------------------------------------------------------------
# F2: Repositories & IPC Models (T1-F2-01 .. T1-F2-06)
# ---------------------------------------------------------------------------


def test_t1_f2_01_profile_repository_get_and_update(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])
    assert profile.name == "Default Deep Work"

    updated = repo_update_profile(
        repos["profile"],
        profile.id,
        app_enforcement_mode="FORCE_CLOSE",
        web_whitelist_only=False,
    )
    assert updated.app_enforcement_mode == "FORCE_CLOSE"
    assert updated.web_whitelist_only is False

    repos2 = get_repos_adapter(isolated_env.db_path)
    reloaded = repo_get_default_profile(repos2["profile"])
    assert reloaded.name == "Default Deep Work"
    assert reloaded.app_enforcement_mode == "FORCE_CLOSE"
    assert reloaded.web_whitelist_only is False


def test_t1_f2_02_allowed_app_repository_crud(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    added = repo_add_allowed_app(
        repos["apps"],
        profile.id,
        "Windows Terminal",
        "wt.exe",
        r"C:\Program Files\WindowsApps\wt.exe",
        True,
    )
    assert isinstance(added.id, int)
    apps = repo_list_allowed_apps(repos["apps"], profile.id)
    assert any(a.id == added.id and a.exe_name == "wt.exe" for a in apps)

    removed = repo_remove_allowed_app(repos["apps"], added.id)
    assert removed in (True, None) or bool(removed)
    apps_after = repo_list_allowed_apps(repos["apps"], profile.id)
    assert all(a.id != added.id for a in apps_after)


def test_t1_f2_03_web_rule_repository_crud(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    r1 = repo_add_web_rule(repos["rules"], profile.id, "reddit.com", "BLOCK")
    r2 = repo_add_web_rule(repos["rules"], profile.id, "arxiv.org", "ALLOW")
    assert r1.id != r2.id

    rules = repo_list_web_rules(repos["rules"], profile.id)
    ids = {r.id for r in rules}
    assert {r1.id, r2.id}.issubset(ids)

    repo_remove_web_rule(repos["rules"], r1.id)
    rules_after = repo_list_web_rules(repos["rules"], profile.id)
    assert all(r.id != r1.id for r in rules_after)
    assert any(r.id == r2.id and r.pattern == "arxiv.org" for r in rules_after)


def test_t1_f2_04_session_repository_lifecycle(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    now = models.utc_now()
    s1 = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "TIMER",
        "",
        "ACTIVE",
    )
    active = repo_get_active_session(repos["sessions"], profile.id)
    assert active is not None and active.id == s1.id

    repo_update_session_status(repos["sessions"], s1.id, "COMPLETED")
    assert repo_get_active_session(repos["sessions"], profile.id) is None

    s2 = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "NONE",
        "",
        "ACTIVE",
    )
    repo_update_session_status(repos["sessions"], s2.id, "UNLOCKED")
    assert repo_get_active_session(repos["sessions"], profile.id) is None

    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    rows = conn.execute("SELECT id, status FROM FOCUS_SESSIONS ORDER BY id;").fetchall()
    assert [(r["id"], r["status"]) for r in rows] == [(s1.id, "COMPLETED"), (s2.id, "UNLOCKED")]


def test_t1_f2_05_policy_snapshot_contract_serialization() -> None:
    models = require_module("focusforge.core.models")
    now = models.utc_now()
    snap = models.PolicySnapshot(
        schema_version=1,
        generated_at_utc=models.format_utc(now),
        session_active=True,
        session_id=12,
        session_end_time_utc=models.format_utc(now + timedelta(hours=3)),
        remaining_seconds=10795,
        lock_type="TIMER",
        profile_id=1,
        profile_name="Default Deep Work",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        web_rules=[{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}],
    )
    payload = json.loads(json.dumps(snap.to_dict()))
    required = {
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
    assert required.issubset(payload.keys())
    assert payload["schema_version"] == 1
    assert payload["session_active"] is True
    assert payload["remaining_seconds"] >= 0


def test_t1_f2_06_session_status_contract_serialization() -> None:
    models = require_module("focusforge.core.models")
    now = models.utc_now()
    st = models.SessionStatus(
        service_running=True,
        service_pid=14200,
        is_elevated=False,
        session_active=True,
        session_id=12,
        status="ACTIVE",
        start_time_utc=models.format_utc(now),
        end_time_utc=models.format_utc(now + timedelta(hours=3)),
        remaining_seconds=10795,
        lock_type="TIMER",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        hosts_status="UNAVAILABLE_NO_ADMIN",
        extension_connected=True,
        last_extension_heartbeat_utc=models.format_utc(now),
        tamper_warnings=[],
    )
    payload = json.loads(json.dumps(st.to_dict()))
    required = {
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
    assert required.issubset(payload.keys())
    assert isinstance(payload["tamper_warnings"], list)


# ---------------------------------------------------------------------------
# F3: Lock Modes & Restart State (T1-F3-01 .. T1-F3-06)
# ---------------------------------------------------------------------------


def test_t1_f3_01_none_lock_immediate_unlock(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    now = models.utc_now()
    sess = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "NONE",
        "",
        "ACTIVE",
    )
    assert _lock_can_unlock(lm, sess, secret="", now_utc=now) is True
    repo_update_session_status(repos["sessions"], sess.id, "UNLOCKED")
    assert repo_get_active_session(repos["sessions"], profile.id) is None


def test_t1_f3_02_timer_lock_blocks_early_allows_post_expiry(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    now = models.utc_now()
    end_dt = now + timedelta(hours=1)
    sess = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(end_dt),
        "TIMER",
        "",
        "ACTIVE",
    )
    assert _lock_can_unlock(lm, sess, secret="", now_utc=now + timedelta(minutes=10)) is False
    assert repo_get_active_session(repos["sessions"], profile.id) is not None

    assert _lock_can_unlock(lm, sess, secret="", now_utc=end_dt + timedelta(seconds=1)) is True


def test_t1_f3_03_random_text_secret_generation_and_hashing() -> None:
    lm = lock_manager_adapter()
    secret, secret_hash = _lock_generate_and_hash(lm, None)
    assert isinstance(secret, str) and len(secret.strip()) >= 8
    assert isinstance(secret_hash, str) and len(secret_hash) >= 16
    assert secret not in secret_hash
    assert _lock_verify_secret(lm, secret, secret_hash) is True


def test_t1_f3_04_random_text_early_unlock_with_valid_secret(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    secret, secret_hash = _lock_generate_and_hash(lm, None)
    now = models.utc_now()
    sess = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(hours=1)),
        "RANDOM_TEXT",
        secret_hash,
        "ACTIVE",
    )
    assert _lock_can_unlock(lm, sess, secret=secret, now_utc=now + timedelta(seconds=5)) is True
    repo_update_session_status(repos["sessions"], sess.id, "UNLOCKED", secret=secret)
    assert repo_get_active_session(repos["sessions"], profile.id) is None


def test_t1_f3_05_restart_recovery_unexpired_active_session(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    repos1 = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos1["profile"])

    now = models.utc_now()
    created = repo_create_session(
        repos1["sessions"],
        profile.id,
        models.format_utc(now),
        models.format_utc(now + timedelta(seconds=1800)),
        "TIMER",
        "",
        "ACTIVE",
    )

    repos2 = get_repos_adapter(isolated_env.db_path)
    recovered = repo_get_active_session(repos2["sessions"], profile.id)
    assert recovered is not None
    assert recovered.id == created.id
    assert recovered.status == "ACTIVE"
    remaining = (models.parse_utc(recovered.end_time) - models.utc_now()).total_seconds()
    assert 1700 <= remaining <= 1805


def test_t1_f3_06_restart_recovery_expired_active_session(isolated_env: Any) -> None:
    init_db_adapter(isolated_env.db_path)
    models = require_module("focusforge.core.models")
    lm = lock_manager_adapter()
    repos = get_repos_adapter(isolated_env.db_path)
    profile = repo_get_default_profile(repos["profile"])

    now = models.utc_now()
    expired = repo_create_session(
        repos["sessions"],
        profile.id,
        models.format_utc(now - timedelta(hours=1)),
        models.format_utc(now - timedelta(seconds=120)),
        "TIMER",
        "",
        "ACTIVE",
    )

    # Trigger startup reconciliation via lock_manager/session repo; never manually mutate DB in test
    reconcile = None
    for mod in (lm, repos["sessions"]):
        for name in (
            "reconcile_expired",
            "reconcile_expired_sessions",
            "recover_active_session",
            "expire_stale_sessions",
        ):
            cand = getattr(mod, name, None)
            if callable(cand):
                reconcile = cand
                break
        if reconcile is not None:
            break

    if reconcile is not None:
        call_with_signature(reconcile, session_repo=repos["sessions"], db_path=isolated_env.db_path, now=now, now_utc=now)

    assert repo_get_active_session(repos["sessions"], profile.id) is None
    conn = isolated_env.track_conn(open_sqlite_conn(isolated_env.db_path))
    status = conn.execute("SELECT status FROM FOCUS_SESSIONS WHERE id=?;", (expired.id,)).fetchone()["status"]
    assert status == "COMPLETED"


# ---------------------------------------------------------------------------
# F4: URL / Domain / Path Matcher (T1-F4-01 .. T1-F4-06)
# ---------------------------------------------------------------------------


def test_t1_f4_01_inactive_session_permits_any_url() -> None:
    res = evaluate_url_adapter(
        "https://www.youtube.com/watch?v=123",
        web_rules=[],
        web_whitelist_only=True,
        session_active=False,
    )
    assert res["allowed"] is True
    assert res["reason"] == "NO_ACTIVE_SESSION"


def test_t1_f4_02_whitelist_only_default_block_and_subdomain_allow() -> None:
    rules = [{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}]
    assert evaluate_url_adapter("https://github.com/user/repo", rules, web_whitelist_only=True)["allowed"] is True
    assert evaluate_url_adapter("https://gist.github.com", rules, web_whitelist_only=True)["allowed"] is True
    yt = evaluate_url_adapter("https://youtube.com", rules, web_whitelist_only=True)
    assert yt["allowed"] is False


def test_t1_f4_03_blacklist_mode_default_allow_and_block_rule() -> None:
    rules = [{"id": 1, "pattern": "reddit.com", "rule_type": "BLOCK"}]
    assert evaluate_url_adapter("https://old.reddit.com/r/python", rules, web_whitelist_only=False)["allowed"] is False
    hn = evaluate_url_adapter("https://news.ycombinator.com", rules, web_whitelist_only=False)
    assert hn["allowed"] is True


def test_t1_f4_04_wildcard_subdomain_matching() -> None:
    rules = [{"id": 1, "pattern": "*.hackthebox.com", "rule_type": "ALLOW"}]
    assert evaluate_url_adapter("https://academy.hackthebox.com/login", rules, web_whitelist_only=True)["allowed"] is True
    assert evaluate_url_adapter("https://app.eu.hackthebox.com", rules, web_whitelist_only=True)["allowed"] is True
    assert evaluate_url_adapter("https://hackthebox.com", rules, web_whitelist_only=True)["allowed"] is False


def test_t1_f4_05_path_and_query_specificity_precedence() -> None:
    rules = [
        {"id": 1, "pattern": "github.com", "rule_type": "ALLOW"},
        {"id": 2, "pattern": "github.com/trending", "rule_type": "BLOCK"},
        {"id": 3, "pattern": "youtube.com", "rule_type": "ALLOW"},
        {"id": 4, "pattern": "youtube.com/watch?v=abc", "rule_type": "BLOCK"},
    ]
    assert evaluate_url_adapter("https://github.com/trending?since=daily", rules, web_whitelist_only=True)["allowed"] is False
    assert evaluate_url_adapter("https://github.com/torvalds/linux", rules, web_whitelist_only=True)["allowed"] is True
    assert evaluate_url_adapter("https://youtube.com/watch?v=abc", rules, web_whitelist_only=True)["allowed"] is False
    assert evaluate_url_adapter("https://youtube.com/watch?v=xyz", rules, web_whitelist_only=True)["allowed"] is True


def test_t1_f4_06_normalization_and_internal_exemptions() -> None:
    rules = [{"id": 1, "pattern": "docs.github.com", "rule_type": "ALLOW"}]
    for url in (
        "HTTPS://WWW.DOCS.GITHUB.COM/en",
        "http://127.0.0.1:48921/policy",
        "http://localhost:48921/status",
        "chrome-extension://abcdefabcdef/blocked.html",
        "about:blank",
    ):
        res = evaluate_url_adapter(url, rules, web_whitelist_only=True, session_active=True)
        assert res["allowed"] is True, f"Expected allowed=True for {url}, got {res}"
