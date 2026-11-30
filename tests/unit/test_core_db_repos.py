"""Unit tests for config, models, SQLite database, repositories, and lock mutation guards."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest

from focusforge.core import (
    APP_NAME,
    DB_FILENAME,
    DEFAULT_ALLOWED_APPS,
    DEFAULT_API_BASE_URL,
    DEFAULT_API_HOST,
    DEFAULT_API_PORT,
    DEFAULT_PIPE_NAME,
    DEFAULT_PROFILE_NAME,
    DEFAULT_SESSION_DURATION_SECONDS,
    DEFAULT_WEB_RULES,
    IPC_SCHEMA_VERSION,
    PROTECTED_PROCESS_NAMES,
    ActiveSessionExistsError,
    AllowedApp,
    AllowedAppRepository,
    ConflictError,
    Database,
    FocusProfile,
    FocusSession,
    LockedSessionError,
    LockViolationError,
    NotFoundError,
    PolicySnapshot,
    ProfileRepository,
    SessionRepository,
    SessionStatus,
    ValidationError,
    WebRule,
    WebRuleRepository,
    build_policy_snapshot,
    build_session_status,
    get_app_data_dir,
    get_default_db_path,
    get_hosts_backup_path,
)


@pytest.fixture
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Database:
    data_dir = tmp_path / "appdata" / "FocusForge"
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.delenv("FOCUSFORGE_DATA_DIR", raising=False)
    monkeypatch.delenv("FOCUSFORGE_DB_PATH", raising=False)
    db = Database(data_dir / DB_FILENAME)
    db.initialize(seed=True)
    return db


def test_config_paths_and_constants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    local_app_data = tmp_path / "localappdata"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.delenv("FOCUSFORGE_DATA_DIR", raising=False)
    monkeypatch.delenv("FOCUSFORGE_DB_PATH", raising=False)

    assert APP_NAME == "FocusForge"
    assert DEFAULT_API_HOST == "127.0.0.1"
    assert DEFAULT_API_PORT == 48921
    assert DEFAULT_API_BASE_URL == "http://127.0.0.1:48921"
    assert DEFAULT_PIPE_NAME == r"\\.\pipe\FocusForgeIPC"
    assert IPC_SCHEMA_VERSION == 1
    assert DEFAULT_SESSION_DURATION_SECONDS == 10800

    assert get_app_data_dir() == local_app_data / "FocusForge"
    assert get_default_db_path() == local_app_data / "FocusForge" / "focusforge.db"
    assert get_hosts_backup_path() == local_app_data / "FocusForge" / "hosts.focusforge.bak"

    custom_dir = tmp_path / "custom_data"
    monkeypatch.setenv("FOCUSFORGE_DATA_DIR", str(custom_dir))
    assert get_app_data_dir() == custom_dir
    assert get_default_db_path() == custom_dir / "focusforge.db"

    custom_db = tmp_path / "override.db"
    monkeypatch.setenv("FOCUSFORGE_DB_PATH", str(custom_db))
    assert get_default_db_path() == custom_db

    # Critical OS + FocusForge protected processes present; user apps excluded
    for name in ("csrss.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "focusforge.exe"):
        assert name in PROTECTED_PROCESS_NAMES
    assert "notepad.exe" not in PROTECTED_PROCESS_NAMES
    assert "python.exe" not in PROTECTED_PROCESS_NAMES


def test_models_roundtrip_and_contract_keys() -> None:
    profile = FocusProfile(
        id=1,
        name="Default Deep Work",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=1,  # type: ignore[arg-type]
        created_at="2026-11-30T05:00:00Z",
    )
    assert profile.web_whitelist_only is True
    assert FocusProfile.from_dict(profile.to_dict()) == profile

    app = AllowedApp(id=2, profile_id=1, display_name="VS Code", exe_name="Code.exe", allow_children=0)  # type: ignore[arg-type]
    assert app.allow_children is False
    assert AllowedApp.from_dict(app.to_dict()) == app

    rule = WebRule(id=3, profile_id=1, pattern="github.com", rule_type="ALLOW")
    assert WebRule.from_dict(rule.to_dict()) == rule
    assert rule.to_policy_dict() == {"id": 3, "pattern": "github.com", "rule_type": "ALLOW"}

    session = FocusSession(
        id=4,
        profile_id=1,
        start_time="2026-11-30T05:00:00Z",
        end_time="2026-11-30T08:00:00Z",
        lock_type="TIMER",
        lock_secret_hash="",
        status="ACTIVE",
    )
    assert FocusSession.from_dict(session.to_dict()) == session

    snapshot = PolicySnapshot(
        schema_version=1,
        generated_at_utc="2026-11-30T05:00:05Z",
        session_active=True,
        session_id=4,
        session_end_time_utc="2026-11-30T08:00:00Z",
        remaining_seconds=10795,
        lock_type="TIMER",
        profile_id=1,
        profile_name="Default Deep Work",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        web_rules=[rule.to_policy_dict()],
    )
    snap_dict = snapshot.to_dict()
    assert set(snap_dict.keys()) == {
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
    assert PolicySnapshot.from_dict(snap_dict) == snapshot

    status = SessionStatus(
        service_running=True,
        service_pid=14200,
        is_elevated=False,
        session_active=True,
        session_id=4,
        status="ACTIVE",
        start_time_utc="2026-11-30T05:00:00Z",
        end_time_utc="2026-11-30T08:00:00Z",
        remaining_seconds=10795,
        lock_type="TIMER",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        hosts_status="UNAVAILABLE_NO_ADMIN",
        extension_connected=True,
        last_extension_heartbeat_utc="2026-11-30T05:00:03Z",
        tamper_warnings=[],
    )
    status_dict = status.to_dict()
    assert set(status_dict.keys()) == {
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
    assert SessionStatus.from_dict(status_dict) == status

    with pytest.raises(ValidationError):
        FocusProfile(id=1, name="Bad", app_enforcement_mode="KILL_ALL")
    with pytest.raises(ValidationError):
        WebRule(id=1, profile_id=1, pattern="github.com", rule_type="REDIRECT")
    with pytest.raises(ValidationError):
        FocusSession(id=1, profile_id=1, start_time="2026-11-30T05:00:00Z", end_time="2026-11-30T06:00:00Z", lock_type="PIN")


def test_models_from_dict_normalizes_none_optional_strings() -> None:
    profile = FocusProfile.from_dict(
        {
            "id": 1,
            "name": "Default Deep Work",
            "app_enforcement_mode": "MINIMIZE",
            "web_whitelist_only": True,
            "created_at": None,
        }
    )
    assert profile.created_at == ""

    app = AllowedApp.from_dict(
        {
            "id": 2,
            "profile_id": 1,
            "display_name": "VS Code",
            "exe_name": "Code.exe",
            "exe_path": None,
            "allow_children": True,
        }
    )
    assert app.exe_path == ""

    session = FocusSession.from_dict(
        {
            "id": 3,
            "profile_id": 1,
            "start_time": "2026-11-30T05:00:00Z",
            "end_time": "2026-11-30T06:00:00Z",
            "lock_type": "NONE",
            "lock_secret_hash": None,
            "status": "ACTIVE",
        }
    )
    assert session.lock_secret_hash == ""


def test_database_wal_foreign_keys_and_idempotent_seeding(isolated_db: Database) -> None:
    with isolated_db.connection() as conn:
        journal = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert str(journal).lower() == "wal"
        assert fk == 1

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert tables == {"FOCUS_PROFILES", "ALLOWED_APPS", "WEB_RULES", "FOCUS_SESSIONS"}

        # R5 Non-Goals guardrail: no pomodoro/calendar/analytics/cloud/user tables
        forbidden = {"pomodoro", "break", "schedule", "calendar", "analytics", "stats", "users", "sync"}
        assert not any(f in t.lower() for t in tables for f in forbidden)

        # CHECK constraint enforcement
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO FOCUS_PROFILES (name, app_enforcement_mode, web_whitelist_only, created_at) "
                "VALUES ('Invalid', 'BOGUS', 1, '2026-11-30T05:00:00Z')"
            )

    profile_repo = ProfileRepository(isolated_db)
    app_repo = AllowedAppRepository(isolated_db)
    rule_repo = WebRuleRepository(isolated_db)
    session_repo = SessionRepository(isolated_db)

    profile = profile_repo.get_default()
    assert profile.name == DEFAULT_PROFILE_NAME
    assert profile.app_enforcement_mode == "MINIMIZE"
    assert profile.web_whitelist_only is True

    apps = app_repo.list_by_profile(profile.id)
    assert len(apps) == len(DEFAULT_ALLOWED_APPS)
    explorer = [a for a in apps if a.exe_name.lower() == "explorer.exe"]
    assert len(explorer) == 1
    assert explorer[0].allow_children is False

    rules = rule_repo.list_by_profile(profile.id)
    assert len(rules) == len(DEFAULT_WEB_RULES)
    assert all(r.rule_type == "ALLOW" for r in rules)

    # No active session on initial seed
    assert session_repo.get_active() is None

    # Mutate seed data then re-run initialize(seed=True): user edits must be preserved
    app_repo.remove(explorer[0].id)
    isolated_db.initialize(seed=True)
    assert len(app_repo.list_by_profile(profile.id)) == len(DEFAULT_ALLOWED_APPS) - 1


def test_database_foreign_key_cascade_on_delete(isolated_db: Database) -> None:
    profile = ProfileRepository(isolated_db).get_default()
    with isolated_db.connection() as conn:
        conn.execute("DELETE FROM FOCUS_PROFILES WHERE id = ?", (profile.id,))
        assert conn.execute("SELECT COUNT(*) FROM ALLOWED_APPS").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM WEB_RULES").fetchone()[0] == 0


def test_crud_and_conflict_validation(isolated_db: Database) -> None:
    profile_repo = ProfileRepository(isolated_db)
    app_repo = AllowedAppRepository(isolated_db)
    rule_repo = WebRuleRepository(isolated_db)

    profile = profile_repo.get_default()
    updated = profile_repo.update(profile.id, app_enforcement_mode="FORCE_CLOSE", web_whitelist_only=False)
    assert updated.app_enforcement_mode == "FORCE_CLOSE"
    assert updated.web_whitelist_only is False

    added_app = app_repo.add(profile.id, "Windows Terminal", "wt.exe", allow_children=True)
    assert added_app.exe_name == "wt.exe"
    with pytest.raises(ConflictError):
        app_repo.add(profile.id, "Windows Terminal Dup", "wt.exe", allow_children=True)
    with pytest.raises(ValidationError):
        app_repo.add(profile.id, "   ", "bad.exe")

    added_rule = rule_repo.add(profile.id, "youtube.com", "BLOCK")
    assert added_rule.rule_type == "BLOCK"
    with pytest.raises(ConflictError):
        rule_repo.add(profile.id, "youtube.com", "BLOCK")
    with pytest.raises(ValidationError):
        rule_repo.add(profile.id, "", "BLOCK")

    rule_repo.remove(added_rule.id)
    with pytest.raises(NotFoundError):
        rule_repo.remove(added_rule.id)


def test_session_lifecycle_restart_persistence_and_expiration(isolated_db: Database) -> None:
    profile = ProfileRepository(isolated_db).get_default()
    session_repo = SessionRepository(isolated_db)
    t0 = datetime(2026, 11, 30, 5, 0, 0, tzinfo=timezone.utc)

    # NONE lock unlocks immediately
    s_none, gen = session_repo.start_session(profile.id, 600, lock_type="NONE", now=t0)
    assert gen is None
    assert s_none.status == "ACTIVE"
    unlocked = session_repo.unlock_session(s_none.id, now=t0 + timedelta(seconds=10))
    assert unlocked.status == "UNLOCKED"

    # TIMER lock persists across simulated DB/repo restart
    t1 = datetime(2026, 11, 30, 6, 0, 0, tzinfo=timezone.utc)
    s_timer, gen2 = session_repo.start_session(profile.id, 300, lock_type="TIMER", now=t1)
    assert gen2 is None

    # Concurrent session rejected
    with pytest.raises(ActiveSessionExistsError):
        session_repo.start_session(profile.id, 60, lock_type="NONE", now=t1 + timedelta(seconds=5))

    # Simulate fresh process reopening the same SQLite DB file
    restarted_db = Database(isolated_db.db_path)
    restarted_repo = SessionRepository(restarted_db)
    recovered = restarted_repo.get_active(now=t1 + timedelta(seconds=100))
    assert recovered is not None
    assert recovered.id == s_timer.id

    with pytest.raises(LockViolationError):
        restarted_repo.unlock_session(s_timer.id, now=t1 + timedelta(seconds=299))

    # Calling unlock_session at exact end_time transitions cleanly to COMPLETED (not NotFoundError)
    completed = restarted_repo.unlock_session(s_timer.id, now=t1 + timedelta(seconds=300))
    assert completed.status == "COMPLETED"
    assert restarted_repo.get_active(now=t1 + timedelta(seconds=301)) is None

    # RANDOM_TEXT lifecycle + restart persistence + auto-expiration
    t2 = datetime(2026, 11, 30, 7, 0, 0, tzinfo=timezone.utc)
    s_rand, secret = restarted_repo.start_session(profile.id, 120, lock_type="RANDOM_TEXT", now=t2)
    assert secret is not None and len(secret) == 24
    assert s_rand.lock_secret_hash.startswith("pbkdf2_sha256$")
    assert secret not in s_rand.lock_secret_hash

    with pytest.raises(LockViolationError):
        restarted_repo.unlock_session(s_rand.id, secret="WRONG", now=t2 + timedelta(seconds=10))

    unlocked_rand = restarted_repo.unlock_session(s_rand.id, secret=secret, now=t2 + timedelta(seconds=15))
    assert unlocked_rand.status == "UNLOCKED"


@pytest.mark.parametrize("lock_type", ["TIMER", "RANDOM_TEXT"])
def test_lock_state_mutation_guards(isolated_db: Database, lock_type: str) -> None:
    profile_repo = ProfileRepository(isolated_db)
    app_repo = AllowedAppRepository(isolated_db)
    rule_repo = WebRuleRepository(isolated_db)
    session_repo = SessionRepository(isolated_db)

    profile = profile_repo.get_default()
    # Set strict FORCE_CLOSE before starting so we can test weakening rejection,
    # or start MINIMIZE -> upgrade to FORCE_CLOSE -> reject downgrade to MINIMIZE
    t0 = datetime(2026, 11, 30, 8, 0, 0, tzinfo=timezone.utc)

    # Pre-create a BLOCK rule and an ALLOW rule, plus an app with allow_children=False
    block_rule = rule_repo.add(profile.id, "reddit.com", "BLOCK")
    allow_rule = rule_repo.add(profile.id, "python.org", "ALLOW")
    explorer = [a for a in app_repo.list_by_profile(profile.id) if a.exe_name.lower() == "explorer.exe"][0]
    code_app = [a for a in app_repo.list_by_profile(profile.id) if a.exe_name == "Code.exe"][0]

    session, _ = session_repo.start_session(profile.id, 600, lock_type=lock_type, now=t0)
    t_mid = t0 + timedelta(seconds=30)

    # Strengthening profile MINIMIZE -> FORCE_CLOSE is allowed
    upgraded = profile_repo.update(profile.id, app_enforcement_mode="FORCE_CLOSE", now=t_mid)
    assert upgraded.app_enforcement_mode == "FORCE_CLOSE"

    # Weakening FORCE_CLOSE -> MINIMIZE is rejected
    with pytest.raises(LockedSessionError):
        profile_repo.update(profile.id, app_enforcement_mode="MINIMIZE", now=t_mid)

    # Weakening web_whitelist_only True -> False is rejected
    with pytest.raises(LockViolationError):
        profile_repo.update(profile.id, web_whitelist_only=False, now=t_mid)

    # Adding AllowedApp is rejected; removing is allowed
    with pytest.raises(LockViolationError):
        app_repo.add(profile.id, "Notepad", "notepad.exe", now=t_mid)
    with pytest.raises(LockViolationError):
        app_repo.update_allow_children(explorer.id, True, now=t_mid)
    tightened_app = app_repo.update_allow_children(code_app.id, False, now=t_mid)
    assert tightened_app.allow_children is False
    app_repo.remove(code_app.id, now=t_mid)

    # Adding ALLOW rule rejected; adding BLOCK rule allowed
    with pytest.raises(LockViolationError):
        rule_repo.add(profile.id, "news.ycombinator.com", "ALLOW", now=t_mid)
    new_block = rule_repo.add(profile.id, "x.com", "BLOCK", now=t_mid)
    assert new_block.rule_type == "BLOCK"

    # Removing BLOCK rule rejected; removing ALLOW rule allowed
    with pytest.raises(LockViolationError):
        rule_repo.remove(block_rule.id, now=t_mid)
    rule_repo.remove(allow_rule.id, now=t_mid)

    # After session expires, all edits are allowed again
    t_after = t0 + timedelta(seconds=601)
    assert session_repo.get_active(now=t_after) is None
    weakened = profile_repo.update(
        profile.id, app_enforcement_mode="MINIMIZE", web_whitelist_only=False, now=t_after
    )
    assert weakened.app_enforcement_mode == "MINIMIZE"
    assert weakened.web_whitelist_only is False
    rule_repo.remove(block_rule.id, now=t_after)
    added_after = app_repo.add(profile.id, "Notepad", "notepad.exe", now=t_after)
    assert added_after.exe_name == "notepad.exe"
    assert session.id > 0


def test_none_lock_allows_mutations_during_active_session(isolated_db: Database) -> None:
    profile_repo = ProfileRepository(isolated_db)
    app_repo = AllowedAppRepository(isolated_db)
    rule_repo = WebRuleRepository(isolated_db)
    session_repo = SessionRepository(isolated_db)

    profile = profile_repo.get_default()
    t0 = datetime(2026, 11, 30, 9, 0, 0, tzinfo=timezone.utc)
    session_repo.start_session(profile.id, 600, lock_type="NONE", now=t0)
    t_mid = t0 + timedelta(seconds=10)

    profile_repo.update(profile.id, web_whitelist_only=False, now=t_mid)
    app_repo.add(profile.id, "Terminal", "wt.exe", now=t_mid)
    rule_repo.add(profile.id, "example.org", "ALLOW", now=t_mid)


def test_snapshot_and_status_builders_never_leak_secrets(isolated_db: Database) -> None:
    profile = ProfileRepository(isolated_db).get_default()
    rules = WebRuleRepository(isolated_db).list_by_profile(profile.id)
    session_repo = SessionRepository(isolated_db)

    t0 = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc)
    session, secret = session_repo.start_session(profile.id, 100, lock_type="RANDOM_TEXT", now=t0)
    assert secret is not None

    t_check = t0 + timedelta(seconds=25)
    snapshot = build_policy_snapshot(profile, rules, session, now=t_check)
    snap_dict = snapshot.to_dict()
    assert snap_dict["session_active"] is True
    assert snap_dict["remaining_seconds"] == 75
    assert snap_dict["lock_type"] == "RANDOM_TEXT"
    assert "lock_secret_hash" not in snap_dict
    assert secret not in str(snap_dict)
    assert session.lock_secret_hash not in str(snap_dict)

    status = build_session_status(
        profile,
        session,
        service_running=True,
        service_pid=999,
        hosts_status="APPLIED",
        extension_connected=True,
        last_extension_heartbeat_utc="2026-11-30T10:00:24Z",
        now=t_check,
    )
    status_dict = status.to_dict()
    assert status_dict["status"] == "ACTIVE"
    assert status_dict["remaining_seconds"] == 75
    assert "lock_secret_hash" not in status_dict
    assert secret not in str(status_dict)
    assert session.lock_secret_hash not in str(status_dict)

    # Expired session passed to builders reports inactive state
    t_expired = t0 + timedelta(seconds=100)
    expired_snap = build_policy_snapshot(profile, rules, session, now=t_expired)
    expired_status = build_session_status(profile, session, now=t_expired)
    assert expired_snap.session_active is False
    assert expired_snap.remaining_seconds == 0
    assert expired_status.session_active is False
    assert expired_status.status == "INACTIVE"
