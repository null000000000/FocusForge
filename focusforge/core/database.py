"""SQLite database initialization, connection management, and default seeding."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Iterator

from focusforge.core.config import (
    DEFAULT_ALLOWED_APPS,
    DEFAULT_PROFILE_NAME,
    DEFAULT_WEB_RULES,
    get_default_db_path,
)
from focusforge.core.models import format_utc, utc_now

SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS FOCUS_PROFILES (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    name                 TEXT NOT NULL UNIQUE,
    app_enforcement_mode TEXT NOT NULL CHECK (app_enforcement_mode IN ('MINIMIZE', 'FORCE_CLOSE')) DEFAULT 'MINIMIZE',
    web_whitelist_only   INTEGER NOT NULL CHECK (web_whitelist_only IN (0, 1)) DEFAULT 1,
    created_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ALLOWED_APPS (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id     INTEGER NOT NULL REFERENCES FOCUS_PROFILES(id) ON DELETE CASCADE,
    display_name   TEXT NOT NULL,
    exe_name       TEXT NOT NULL,
    exe_path       TEXT NOT NULL DEFAULT '',
    allow_children INTEGER NOT NULL CHECK (allow_children IN (0, 1)) DEFAULT 1,
    UNIQUE(profile_id, exe_name, exe_path)
);

CREATE TABLE IF NOT EXISTS WEB_RULES (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL REFERENCES FOCUS_PROFILES(id) ON DELETE CASCADE,
    pattern    TEXT NOT NULL,
    rule_type  TEXT NOT NULL CHECK (rule_type IN ('ALLOW', 'BLOCK')),
    UNIQUE(profile_id, pattern, rule_type)
);

CREATE TABLE IF NOT EXISTS FOCUS_SESSIONS (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id       INTEGER NOT NULL REFERENCES FOCUS_PROFILES(id) ON DELETE CASCADE,
    start_time       TEXT NOT NULL,
    end_time         TEXT NOT NULL,
    lock_type        TEXT NOT NULL CHECK (lock_type IN ('NONE', 'TIMER', 'RANDOM_TEXT')) DEFAULT 'NONE',
    lock_secret_hash TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL CHECK (status IN ('ACTIVE', 'COMPLETED', 'UNLOCKED')) DEFAULT 'ACTIVE'
);

CREATE INDEX IF NOT EXISTS idx_focus_sessions_profile_status
    ON FOCUS_SESSIONS(profile_id, status);
"""


class Database:
    """Manages SQLite connections, WAL initialization, schema DDL, and idempotent seeding."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path: Path = get_default_db_path(db_path)

    def connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with foreign_keys and busy_timeout configured."""
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a managed SQLite connection that commits/rolls back and always closes."""
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self, seed: bool = True) -> None:
        """Enable WAL mode, create schema tables/indexes, and optionally seed defaults."""
        with self.connection() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(SCHEMA_DDL)
            if seed:
                self.seed_defaults(conn)

    def seed_defaults(self, conn: sqlite3.Connection) -> None:
        """Idempotently seed default profile, allowed apps, and web rules when DB is empty."""
        row = conn.execute("SELECT COUNT(*) AS cnt FROM FOCUS_PROFILES").fetchone()
        if row is not None and int(row["cnt"]) > 0:
            return

        created_at = format_utc(utc_now())
        cursor = conn.execute(
            """
            INSERT INTO FOCUS_PROFILES (name, app_enforcement_mode, web_whitelist_only, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (DEFAULT_PROFILE_NAME, "MINIMIZE", 1, created_at),
        )
        profile_id = int(cursor.lastrowid)

        conn.executemany(
            """
            INSERT INTO ALLOWED_APPS (profile_id, display_name, exe_name, exe_path, allow_children)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (profile_id, display_name, exe_name, exe_path, 1 if allow_children else 0)
                for display_name, exe_name, exe_path, allow_children in DEFAULT_ALLOWED_APPS
            ],
        )

        conn.executemany(
            """
            INSERT INTO WEB_RULES (profile_id, pattern, rule_type)
            VALUES (?, ?, ?)
            """,
            [(profile_id, pattern, rule_type) for pattern, rule_type in DEFAULT_WEB_RULES],
        )
