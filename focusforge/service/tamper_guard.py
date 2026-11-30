"""Tamper protection: startup session recovery, hosts integrity, and extension heartbeat guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import logging
import threading
from typing import Any, Callable, Mapping, Sequence

import psutil

from focusforge.core.database import Database
from focusforge.core.models import FocusProfile, FocusSession, WebRule, format_utc, parse_utc, utc_now
from focusforge.core.repositories import (
    ProfileRepository,
    SessionRepository,
    WebRuleRepository,
)
from focusforge.service.hosts_enforcer import HostsEnforcer

logger = logging.getLogger(__name__)

BROWSER_EXE_NAMES: frozenset[str] = frozenset({"brave.exe", "chrome.exe", "msedge.exe"})
DEFAULT_HEARTBEAT_TIMEOUT_SECONDS = 20.0


@dataclass(frozen=True)
class RecoveryResult:
    """Summary of startup session & hosts recovery."""

    session_resumed: bool
    session_id: int | None
    expired_reconciled: int
    hosts_status: str


@dataclass(frozen=True)
class TamperState:
    """Snapshot of tamper-guard status and warnings for SessionStatus."""

    hosts_status: str
    extension_connected: bool
    last_extension_heartbeat_utc: str | None
    tamper_warnings: list[str] = field(default_factory=list)


def _default_process_names() -> set[str]:
    names: set[str] = set()
    for proc in psutil.process_iter(attrs=["name"]):
        try:
            name = proc.info.get("name")
            if name:
                names.add(str(name).strip().lower())
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return names


def _extract_status(result: Any, fallback: str) -> str:
    if isinstance(result, Mapping) and "status" in result:
        return str(result["status"])
    if isinstance(result, str):
        return result
    return fallback


class TamperGuard:
    """Monitors hosts file integrity, extension heartbeats, and restart recovery."""

    def __init__(
        self,
        db: Database,
        db_lock: threading.Lock,
        hosts_enforcer: HostsEnforcer,
        *,
        heartbeat_timeout_seconds: float = DEFAULT_HEARTBEAT_TIMEOUT_SECONDS,
        process_names_fn: Callable[[], set[str]] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._db = db
        self._db_lock = db_lock
        self._hosts = hosts_enforcer
        self._heartbeat_timeout_seconds = max(0.1, float(heartbeat_timeout_seconds))
        self._process_names_fn = process_names_fn or _default_process_names
        self._now_fn = now_fn or utc_now

        self._profiles = ProfileRepository(db)
        self._rules = WebRuleRepository(db)
        self._sessions = SessionRepository(db)

        self._state_lock = threading.Lock()
        self._last_heartbeat_dt: datetime | None = None
        self._last_heartbeat_meta: dict[str, Any] = {}
        self._last_hosts_status: str = getattr(hosts_enforcer, "status", "INACTIVE")
        self._last_warnings: list[str] = []

    def record_heartbeat(self, payload: Mapping[str, Any] | None = None) -> None:
        """Record an extension heartbeat timestamp in a thread-safe manner."""
        now = parse_utc(self._now_fn())
        with self._state_lock:
            self._last_heartbeat_dt = now
            self._last_heartbeat_meta = dict(payload or {})

    def _compute_heartbeat_state(self, now: datetime) -> tuple[bool, str | None]:
        with self._state_lock:
            last_hb = self._last_heartbeat_dt
        if last_hb is None:
            return False, None
        elapsed = (now - last_hb).total_seconds()
        connected = elapsed <= self._heartbeat_timeout_seconds
        return connected, format_utc(last_hb)

    def recover_on_startup(self) -> RecoveryResult:
        """Resume unexpired ACTIVE session or reconcile expired ones and clean stale hosts."""
        now = parse_utc(self._now_fn())
        with self._db_lock:
            expired = self._sessions.reconcile_expired(now=now)
            active = self._sessions.get_active(now=now)
            profile = self._profiles.get_default()
            web_rules = self._rules.list_by_profile(profile.id)

        if active is not None:
            res = self._hosts.apply(web_rules)
            hosts_status = _extract_status(res, getattr(self._hosts, "status", "INACTIVE"))
            with self._state_lock:
                self._last_hosts_status = hosts_status
                self._last_warnings = []
            return RecoveryResult(
                session_resumed=True,
                session_id=active.id,
                expired_reconciled=expired,
                hosts_status=hosts_status,
            )

        res = self._hosts.remove()
        hosts_status = _extract_status(res, getattr(self._hosts, "status", "INACTIVE"))
        with self._state_lock:
            self._last_hosts_status = hosts_status
            self._last_warnings = []
        return RecoveryResult(
            session_resumed=False,
            session_id=None,
            expired_reconciled=expired,
            hosts_status=hosts_status,
        )

    def sync_policy(
        self,
        active_session: FocusSession | None,
        profile: FocusProfile,
        web_rules: Sequence[WebRule],
    ) -> TamperState:
        """Apply or remove hosts rules on intentional policy/session transitions cleanly."""
        _ = profile
        now = parse_utc(self._now_fn())
        warnings: list[str] = []

        is_active = (
            active_session is not None
            and active_session.status == "ACTIVE"
            and parse_utc(active_session.end_time) > now
        )
        if is_active:
            res = self._hosts.apply(web_rules)
            hosts_status = _extract_status(res, getattr(self._hosts, "status", "INACTIVE"))
            if hosts_status == "ERROR":
                warnings.append("HOSTS_ERROR: Failed to apply managed hosts entries")
        else:
            if getattr(self._hosts, "status", "INACTIVE") == "APPLIED":
                res = self._hosts.remove()
                hosts_status = _extract_status(res, getattr(self._hosts, "status", "INACTIVE"))
            else:
                hosts_status = getattr(self._hosts, "status", "INACTIVE")

        ext_connected, last_hb_utc = self._compute_heartbeat_state(now)
        with self._state_lock:
            self._last_hosts_status = hosts_status
            self._last_warnings = list(warnings)

        return TamperState(
            hosts_status=hosts_status,
            extension_connected=ext_connected,
            last_extension_heartbeat_utc=last_hb_utc,
            tamper_warnings=warnings,
        )

    def evaluate_step(
        self,
        active_session: FocusSession | None,
        profile: FocusProfile,
        web_rules: Sequence[WebRule],
    ) -> TamperState:
        """Verify hosts integrity and extension heartbeat liveness for one enforcement tick."""
        _ = profile
        now = parse_utc(self._now_fn())
        warnings: list[str] = []

        if active_session is not None and active_session.status == "ACTIVE":
            res = self._hosts.verify_and_restore(web_rules)
            hosts_status = _extract_status(res, getattr(self._hosts, "status", "INACTIVE"))
            if isinstance(res, Mapping):
                if res.get("tampered") and res.get("restored"):
                    warnings.append(
                        "HOSTS_TAMPER_RESTORED: Managed hosts entries were modified and restored"
                    )
                elif hosts_status == "ERROR":
                    warnings.append(
                        "HOSTS_ERROR: Failed to verify or restore managed hosts entries"
                    )

            ext_connected, last_hb_utc = self._compute_heartbeat_state(now)
            try:
                proc_names = {n.strip().lower() for n in self._process_names_fn()}
            except Exception:
                proc_names = set()
            if BROWSER_EXE_NAMES.intersection(proc_names) and not ext_connected:
                warnings.append(
                    "EXTENSION_HEARTBEAT_STALE: Browser running without recent extension heartbeat"
                )
        else:
            if getattr(self._hosts, "status", "INACTIVE") == "APPLIED":
                res = self._hosts.remove()
                hosts_status = _extract_status(res, getattr(self._hosts, "status", "INACTIVE"))
            else:
                hosts_status = getattr(self._hosts, "status", "INACTIVE")
            ext_connected, last_hb_utc = self._compute_heartbeat_state(now)

        with self._state_lock:
            self._last_hosts_status = hosts_status
            self._last_warnings = list(warnings)

        return TamperState(
            hosts_status=hosts_status,
            extension_connected=ext_connected,
            last_extension_heartbeat_utc=last_hb_utc,
            tamper_warnings=warnings,
        )

    def get_snapshot_state(self) -> TamperState:
        """Return current thread-safe TamperState with fresh heartbeat evaluation."""
        now = parse_utc(self._now_fn())
        ext_connected, last_hb_utc = self._compute_heartbeat_state(now)
        with self._state_lock:
            return TamperState(
                hosts_status=self._last_hosts_status,
                extension_connected=ext_connected,
                last_extension_heartbeat_utc=last_hb_utc,
                tamper_warnings=list(self._last_warnings),
            )
