"""SQLite repositories, lock-state mutation guards, and IPC snapshot/status builders."""

from __future__ import annotations

from datetime import datetime, timedelta
import sqlite3
from typing import Sequence

from focusforge.core.config import (
    DEFAULT_SESSION_DURATION_SECONDS,
    IPC_SCHEMA_VERSION,
    MAX_SESSION_DURATION_SECONDS,
    MIN_SESSION_DURATION_SECONDS,
)
from focusforge.core.database import Database
from focusforge.core.lock_manager import (
    evaluate_unlock,
    is_session_locked,
    prepare_session_lock,
)
from focusforge.core.models import (
    APP_ENFORCEMENT_MODES,
    HOSTS_STATUSES,
    LOCK_TYPES,
    WEB_RULE_TYPES,
    ActiveSessionExistsError,
    AllowedApp,
    ConflictError,
    FocusProfile,
    FocusSession,
    LockViolationError,
    NotFoundError,
    PolicySnapshot,
    SessionStatus,
    ValidationError,
    WebRule,
    format_utc,
    parse_utc,
    utc_now,
)


def _row_to_profile(row: sqlite3.Row) -> FocusProfile:
    return FocusProfile(
        id=int(row["id"]),
        name=str(row["name"]),
        app_enforcement_mode=str(row["app_enforcement_mode"]),
        web_whitelist_only=bool(row["web_whitelist_only"]),
        created_at=str(row["created_at"]),
    )


def _row_to_allowed_app(row: sqlite3.Row) -> AllowedApp:
    return AllowedApp(
        id=int(row["id"]),
        profile_id=int(row["profile_id"]),
        display_name=str(row["display_name"]),
        exe_name=str(row["exe_name"]),
        exe_path=str(row["exe_path"]),
        allow_children=bool(row["allow_children"]),
    )


def _row_to_web_rule(row: sqlite3.Row) -> WebRule:
    return WebRule(
        id=int(row["id"]),
        profile_id=int(row["profile_id"]),
        pattern=str(row["pattern"]),
        rule_type=str(row["rule_type"]),
    )


def _row_to_session(row: sqlite3.Row) -> FocusSession:
    return FocusSession(
        id=int(row["id"]),
        profile_id=int(row["profile_id"]),
        start_time=str(row["start_time"]),
        end_time=str(row["end_time"]),
        lock_type=str(row["lock_type"]),
        lock_secret_hash=str(row["lock_secret_hash"]),
        status=str(row["status"]),
    )


def _reconcile_expired_sessions_conn(
    conn: sqlite3.Connection, current_now: datetime
) -> int:
    """Mark any ACTIVE session with end_time <= current_now as COMPLETED."""
    rows = conn.execute(
        "SELECT id, end_time FROM FOCUS_SESSIONS WHERE status = 'ACTIVE'"
    ).fetchall()
    expired_ids: list[int] = []
    for row in rows:
        if parse_utc(str(row["end_time"])) <= current_now:
            expired_ids.append(int(row["id"]))
    if expired_ids:
        conn.executemany(
            "UPDATE FOCUS_SESSIONS SET status = 'COMPLETED' WHERE id = ?",
            [(sid,) for sid in expired_ids],
        )
    return len(expired_ids)


def _get_active_session_conn(
    conn: sqlite3.Connection, *, now: datetime | None = None
) -> FocusSession | None:
    current_now = parse_utc(now) if now is not None else utc_now()
    _reconcile_expired_sessions_conn(conn, current_now)
    row = conn.execute(
        "SELECT * FROM FOCUS_SESSIONS WHERE status = 'ACTIVE' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return _row_to_session(row) if row is not None else None


def _require_profile_conn(conn: sqlite3.Connection, profile_id: int) -> FocusProfile:
    row = conn.execute(
        "SELECT * FROM FOCUS_PROFILES WHERE id = ?",
        (int(profile_id),),
    ).fetchone()
    if row is None:
        raise NotFoundError(f"FocusProfile id={profile_id} not found")
    return _row_to_profile(row)


class ProfileRepository:
    """Repository for the single editable FocusProfile."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_default(self) -> FocusProfile:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM FOCUS_PROFILES ORDER BY id ASC LIMIT 1"
            ).fetchone()
            if row is None:
                raise NotFoundError("Default FocusProfile not found; database may not be initialized")
            return _row_to_profile(row)

    def get_by_id(self, profile_id: int) -> FocusProfile:
        with self.db.connection() as conn:
            return _require_profile_conn(conn, profile_id)

    def update(
        self,
        profile_id: int | None = None,
        *,
        app_enforcement_mode: str | None = None,
        web_whitelist_only: bool | None = None,
        name: str | None = None,
        now: datetime | None = None,
    ) -> FocusProfile:
        if app_enforcement_mode is not None and app_enforcement_mode not in APP_ENFORCEMENT_MODES:
            raise ValidationError(
                f"Invalid app_enforcement_mode {app_enforcement_mode!r}; expected one of {APP_ENFORCEMENT_MODES}"
            )
        if web_whitelist_only is not None and not isinstance(web_whitelist_only, bool):
            raise ValidationError("web_whitelist_only must be a boolean")
        if name is not None:
            if not isinstance(name, str) or not name.strip():
                raise ValidationError("Profile name must be non-empty")
            name = name.strip()

        current_now = parse_utc(now) if now is not None else utc_now()
        with self.db.connection() as conn:
            if profile_id is None:
                row = conn.execute(
                    "SELECT * FROM FOCUS_PROFILES ORDER BY id ASC LIMIT 1"
                ).fetchone()
                if row is None:
                    raise NotFoundError("Default FocusProfile not found")
                existing = _row_to_profile(row)
            else:
                existing = _require_profile_conn(conn, profile_id)

            active_session = _get_active_session_conn(conn, now=current_now)
            if is_session_locked(active_session, now=current_now):
                if (
                    app_enforcement_mode is not None
                    and existing.app_enforcement_mode == "FORCE_CLOSE"
                    and app_enforcement_mode == "MINIMIZE"
                ):
                    raise LockViolationError(
                        "Cannot weaken app_enforcement_mode from FORCE_CLOSE to MINIMIZE during a locked session"
                    )
                if (
                    web_whitelist_only is not None
                    and existing.web_whitelist_only is True
                    and web_whitelist_only is False
                ):
                    raise LockViolationError(
                        "Cannot disable web_whitelist_only during a locked session"
                    )

            new_name = name if name is not None else existing.name
            new_mode = (
                app_enforcement_mode
                if app_enforcement_mode is not None
                else existing.app_enforcement_mode
            )
            new_whitelist = (
                web_whitelist_only
                if web_whitelist_only is not None
                else existing.web_whitelist_only
            )

            try:
                conn.execute(
                    """
                    UPDATE FOCUS_PROFILES
                    SET name = ?, app_enforcement_mode = ?, web_whitelist_only = ?
                    WHERE id = ?
                    """,
                    (new_name, new_mode, 1 if new_whitelist else 0, existing.id),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(f"Profile name conflict: {new_name!r}") from exc

            return _require_profile_conn(conn, existing.id)


class AllowedAppRepository:
    """Repository for ALLOWED_APPS with lock-state mutation guards."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def list_by_profile(self, profile_id: int) -> list[AllowedApp]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM ALLOWED_APPS WHERE profile_id = ? ORDER BY id ASC",
                (int(profile_id),),
            ).fetchall()
            return [_row_to_allowed_app(r) for r in rows]

    def get_by_id(self, app_id: int) -> AllowedApp:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM ALLOWED_APPS WHERE id = ?",
                (int(app_id),),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"AllowedApp id={app_id} not found")
            return _row_to_allowed_app(row)

    def add(
        self,
        profile_id: int,
        display_name: str,
        exe_name: str,
        exe_path: str = "",
        allow_children: bool = True,
        *,
        now: datetime | None = None,
    ) -> AllowedApp:
        if not isinstance(display_name, str) or not display_name.strip():
            raise ValidationError("display_name must be non-empty")
        if not isinstance(exe_name, str) or not exe_name.strip():
            raise ValidationError("exe_name must be non-empty")
        if not isinstance(allow_children, bool):
            raise ValidationError("allow_children must be a boolean")

        clean_display = display_name.strip()
        clean_exe = exe_name.strip()
        clean_path = str(exe_path or "").strip()
        current_now = parse_utc(now) if now is not None else utc_now()

        with self.db.connection() as conn:
            _require_profile_conn(conn, profile_id)
            active_session = _get_active_session_conn(conn, now=current_now)
            if is_session_locked(active_session, now=current_now):
                raise LockViolationError(
                    "Cannot add an allowed application during an active locked session"
                )
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO ALLOWED_APPS (profile_id, display_name, exe_name, exe_path, allow_children)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        int(profile_id),
                        clean_display,
                        clean_exe,
                        clean_path,
                        1 if allow_children else 0,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    f"AllowedApp already exists for exe_name={clean_exe!r}, exe_path={clean_path!r}"
                ) from exc

            row = conn.execute(
                "SELECT * FROM ALLOWED_APPS WHERE id = ?",
                (int(cursor.lastrowid),),
            ).fetchone()
            assert row is not None
            return _row_to_allowed_app(row)

    def update_allow_children(
        self,
        app_id: int,
        allow_children: bool,
        *,
        now: datetime | None = None,
    ) -> AllowedApp:
        if not isinstance(allow_children, bool):
            raise ValidationError("allow_children must be a boolean")
        current_now = parse_utc(now) if now is not None else utc_now()

        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM ALLOWED_APPS WHERE id = ?",
                (int(app_id),),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"AllowedApp id={app_id} not found")
            existing = _row_to_allowed_app(row)

            active_session = _get_active_session_conn(conn, now=current_now)
            if is_session_locked(active_session, now=current_now):
                if existing.allow_children is False and allow_children is True:
                    raise LockViolationError(
                        "Cannot enable allow_children during an active locked session"
                    )

            conn.execute(
                "UPDATE ALLOWED_APPS SET allow_children = ? WHERE id = ?",
                (1 if allow_children else 0, existing.id),
            )
            updated = conn.execute(
                "SELECT * FROM ALLOWED_APPS WHERE id = ?",
                (existing.id,),
            ).fetchone()
            assert updated is not None
            return _row_to_allowed_app(updated)

    def remove(self, app_id: int, *, now: datetime | None = None) -> None:
        _ = now
        with self.db.connection() as conn:
            cursor = conn.execute(
                "DELETE FROM ALLOWED_APPS WHERE id = ?",
                (int(app_id),),
            )
            if cursor.rowcount == 0:
                raise NotFoundError(f"AllowedApp id={app_id} not found")


class WebRuleRepository:
    """Repository for WEB_RULES with lock-state mutation guards."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def list_by_profile(self, profile_id: int) -> list[WebRule]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM WEB_RULES WHERE profile_id = ? ORDER BY id ASC",
                (int(profile_id),),
            ).fetchall()
            return [_row_to_web_rule(r) for r in rows]

    def get_by_id(self, rule_id: int) -> WebRule:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM WEB_RULES WHERE id = ?",
                (int(rule_id),),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"WebRule id={rule_id} not found")
            return _row_to_web_rule(row)

    def add(
        self,
        profile_id: int,
        pattern: str,
        rule_type: str,
        *,
        now: datetime | None = None,
    ) -> WebRule:
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValidationError("pattern must be non-empty")
        if rule_type not in WEB_RULE_TYPES:
            raise ValidationError(
                f"Invalid rule_type {rule_type!r}; expected one of {WEB_RULE_TYPES}"
            )
        clean_pattern = pattern.strip()
        current_now = parse_utc(now) if now is not None else utc_now()

        with self.db.connection() as conn:
            _require_profile_conn(conn, profile_id)
            active_session = _get_active_session_conn(conn, now=current_now)
            if is_session_locked(active_session, now=current_now) and rule_type == "ALLOW":
                raise LockViolationError(
                    "Cannot add an ALLOW web rule during an active locked session"
                )
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO WEB_RULES (profile_id, pattern, rule_type)
                    VALUES (?, ?, ?)
                    """,
                    (int(profile_id), clean_pattern, rule_type),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    f"WebRule already exists for pattern={clean_pattern!r}, rule_type={rule_type!r}"
                ) from exc

            row = conn.execute(
                "SELECT * FROM WEB_RULES WHERE id = ?",
                (int(cursor.lastrowid),),
            ).fetchone()
            assert row is not None
            return _row_to_web_rule(row)

    def remove(self, rule_id: int, *, now: datetime | None = None) -> None:
        current_now = parse_utc(now) if now is not None else utc_now()
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM WEB_RULES WHERE id = ?",
                (int(rule_id),),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"WebRule id={rule_id} not found")
            existing = _row_to_web_rule(row)

            active_session = _get_active_session_conn(conn, now=current_now)
            if is_session_locked(active_session, now=current_now) and existing.rule_type == "BLOCK":
                raise LockViolationError(
                    "Cannot remove a BLOCK web rule during an active locked session"
                )

            conn.execute("DELETE FROM WEB_RULES WHERE id = ?", (existing.id,))


class SessionRepository:
    """Repository for FOCUS_SESSIONS lifecycle, restart recovery, and unlock enforcement."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def reconcile_expired(self, *, now: datetime | None = None) -> int:
        current_now = parse_utc(now) if now is not None else utc_now()
        with self.db.connection() as conn:
            return _reconcile_expired_sessions_conn(conn, current_now)

    def get_active(self, *, now: datetime | None = None) -> FocusSession | None:
        current_now = parse_utc(now) if now is not None else utc_now()
        with self.db.connection() as conn:
            return _get_active_session_conn(conn, now=current_now)

    def get_by_id(self, session_id: int) -> FocusSession:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM FOCUS_SESSIONS WHERE id = ?",
                (int(session_id),),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"FocusSession id={session_id} not found")
            return _row_to_session(row)

    def list_by_profile(self, profile_id: int) -> list[FocusSession]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM FOCUS_SESSIONS WHERE profile_id = ? ORDER BY id DESC",
                (int(profile_id),),
            ).fetchall()
            return [_row_to_session(r) for r in rows]

    def start_session(
        self,
        profile_id: int,
        duration_seconds: int = DEFAULT_SESSION_DURATION_SECONDS,
        lock_type: str = "NONE",
        lock_secret: str | None = None,
        *,
        now: datetime | None = None,
    ) -> tuple[FocusSession, str | None]:
        if (
            not isinstance(duration_seconds, int)
            or isinstance(duration_seconds, bool)
            or duration_seconds < MIN_SESSION_DURATION_SECONDS
            or duration_seconds > MAX_SESSION_DURATION_SECONDS
        ):
            raise ValidationError(
                f"duration_seconds must be an integer between {MIN_SESSION_DURATION_SECONDS} "
                f"and {MAX_SESSION_DURATION_SECONDS}"
            )
        if lock_type not in LOCK_TYPES:
            raise ValidationError(
                f"Invalid lock_type {lock_type!r}; expected one of {LOCK_TYPES}"
            )

        try:
            prep = prepare_session_lock(lock_type, lock_secret)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc

        start_dt = parse_utc(now) if now is not None else utc_now()
        end_dt = start_dt + timedelta(seconds=duration_seconds)

        with self.db.connection() as conn:
            _require_profile_conn(conn, profile_id)
            existing = _get_active_session_conn(conn, now=start_dt)
            if existing is not None:
                raise ActiveSessionExistsError(
                    f"FocusSession id={existing.id} is already active"
                )

            cursor = conn.execute(
                """
                INSERT INTO FOCUS_SESSIONS (
                    profile_id, start_time, end_time, lock_type, lock_secret_hash, status
                )
                VALUES (?, ?, ?, ?, ?, 'ACTIVE')
                """,
                (
                    int(profile_id),
                    format_utc(start_dt),
                    format_utc(end_dt),
                    prep.lock_type,
                    prep.lock_secret_hash,
                ),
            )
            row = conn.execute(
                "SELECT * FROM FOCUS_SESSIONS WHERE id = ?",
                (int(cursor.lastrowid),),
            ).fetchone()
            assert row is not None
            return _row_to_session(row), prep.generated_secret

    def unlock_session(
        self,
        session_id: int | None = None,
        *,
        secret: str | None = None,
        now: datetime | None = None,
    ) -> FocusSession:
        """Attempt to unlock (or complete if expired) an active session.

        Checks the target ACTIVE row BEFORE auto-expiring so an expired TIMER or
        RANDOM_TEXT session cleanly transitions to COMPLETED rather than raising NotFoundError.
        """
        current_now = parse_utc(now) if now is not None else utc_now()

        with self.db.connection() as conn:
            if session_id is None:
                row = conn.execute(
                    "SELECT * FROM FOCUS_SESSIONS WHERE status = 'ACTIVE' ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    raise NotFoundError("No active focus session found")
                session = _row_to_session(row)
            else:
                row = conn.execute(
                    "SELECT * FROM FOCUS_SESSIONS WHERE id = ?",
                    (int(session_id),),
                ).fetchone()
                if row is None:
                    raise NotFoundError(f"FocusSession id={session_id} not found")
                session = _row_to_session(row)
                if session.status != "ACTIVE":
                    raise ConflictError(
                        f"FocusSession id={session.id} is already {session.status}"
                    )

            decision = evaluate_unlock(session, secret=secret, now=current_now)
            if not decision.allowed or decision.target_status is None:
                raise LockViolationError(
                    f"Cannot unlock session id={session.id}: {decision.reason}"
                )

            conn.execute(
                "UPDATE FOCUS_SESSIONS SET status = ? WHERE id = ?",
                (decision.target_status, session.id),
            )
            updated = conn.execute(
                "SELECT * FROM FOCUS_SESSIONS WHERE id = ?",
                (session.id,),
            ).fetchone()
            assert updated is not None
            return _row_to_session(updated)


def build_policy_snapshot(
    profile: FocusProfile,
    web_rules: Sequence[WebRule],
    active_session: FocusSession | None,
    *,
    now: datetime | None = None,
    schema_version: int = IPC_SCHEMA_VERSION,
) -> PolicySnapshot:
    """Build the 12-field PolicySnapshot HTTP contract without exposing lock secrets."""
    current_now = parse_utc(now) if now is not None else utc_now()
    running = False
    session_id: int | None = None
    session_end_utc: str | None = None
    remaining_seconds = 0
    lock_type = "NONE"

    if active_session is not None and active_session.status == "ACTIVE":
        end_dt = parse_utc(active_session.end_time)
        if end_dt > current_now:
            running = True
            session_id = active_session.id
            session_end_utc = format_utc(end_dt)
            remaining_seconds = max(0, int((end_dt - current_now).total_seconds()))
            lock_type = active_session.lock_type

    return PolicySnapshot(
        schema_version=schema_version,
        generated_at_utc=format_utc(current_now),
        session_active=running,
        session_id=session_id,
        session_end_time_utc=session_end_utc,
        remaining_seconds=remaining_seconds,
        lock_type=lock_type,
        profile_id=profile.id,
        profile_name=profile.name,
        app_enforcement_mode=profile.app_enforcement_mode,
        web_whitelist_only=profile.web_whitelist_only,
        web_rules=[r.to_policy_dict() for r in web_rules],
    )


def build_session_status(
    profile: FocusProfile,
    active_session: FocusSession | None,
    *,
    service_running: bool = False,
    service_pid: int | None = None,
    is_elevated: bool = False,
    hosts_status: str = "INACTIVE",
    extension_connected: bool = False,
    last_extension_heartbeat_utc: str | None = None,
    tamper_warnings: Sequence[str] = (),
    now: datetime | None = None,
) -> SessionStatus:
    """Build the 16-field SessionStatus IPC/HTTP contract without exposing lock secrets."""
    if hosts_status not in HOSTS_STATUSES:
        raise ValidationError(
            f"Invalid hosts_status {hosts_status!r}; expected one of {HOSTS_STATUSES}"
        )

    current_now = parse_utc(now) if now is not None else utc_now()
    running = False
    session_id: int | None = None
    status_str = "INACTIVE"
    start_utc: str | None = None
    end_utc: str | None = None
    remaining_seconds = 0
    lock_type = "NONE"

    if active_session is not None and active_session.status == "ACTIVE":
        parsed_end = parse_utc(active_session.end_time)
        if parsed_end > current_now:
            running = True
            session_id = active_session.id
            status_str = "ACTIVE"
            start_utc = format_utc(parse_utc(active_session.start_time))
            end_utc = format_utc(parsed_end)
            remaining_seconds = max(0, int((parsed_end - current_now).total_seconds()))
            lock_type = active_session.lock_type

    return SessionStatus(
        service_running=service_running,
        service_pid=service_pid,
        is_elevated=is_elevated,
        session_active=running,
        session_id=session_id,
        status=status_str,
        start_time_utc=start_utc,
        end_time_utc=end_utc,
        remaining_seconds=remaining_seconds,
        lock_type=lock_type,
        app_enforcement_mode=profile.app_enforcement_mode,
        web_whitelist_only=profile.web_whitelist_only,
        hosts_status=hosts_status,
        extension_connected=extension_connected,
        last_extension_heartbeat_utc=last_extension_heartbeat_utc,
        tamper_warnings=list(tamper_warnings),
    )
