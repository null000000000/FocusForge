"""Domain exceptions, UTC timestamp helpers, and contract dataclasses for FocusForge."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

APP_ENFORCEMENT_MODES: tuple[str, ...] = ("MINIMIZE", "FORCE_CLOSE")
WEB_RULE_TYPES: tuple[str, ...] = ("ALLOW", "BLOCK")
LOCK_TYPES: tuple[str, ...] = ("NONE", "TIMER", "RANDOM_TEXT")
SESSION_STATUSES: tuple[str, ...] = ("ACTIVE", "COMPLETED", "UNLOCKED")
HOSTS_STATUSES: tuple[str, ...] = ("INACTIVE", "APPLIED", "UNAVAILABLE_NO_ADMIN", "ERROR")
SESSION_DISPLAY_STATUSES: tuple[str, ...] = ("INACTIVE", "ACTIVE", "COMPLETED", "UNLOCKED")


class FocusForgeError(Exception):
    """Base exception for all FocusForge domain errors."""


class ValidationError(FocusForgeError):
    """Raised when input parameters or contract values fail validation."""


class NotFoundError(FocusForgeError):
    """Raised when a requested entity does not exist."""


class ConflictError(FocusForgeError):
    """Raised when an operation conflicts with existing state or uniqueness rules."""


class ActiveSessionExistsError(ConflictError):
    """Raised when attempting to start a session while another session is active."""


class LockViolationError(FocusForgeError):
    """Raised when an action violates an active TIMER or RANDOM_TEXT session lock."""


LockedSessionError = LockViolationError


def utc_now() -> datetime:
    """Return current UTC datetime truncated to whole seconds."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def format_utc(dt: datetime) -> str:
    """Format a datetime as an ISO-8601 UTC string with trailing 'Z'."""
    if dt.tzinfo is None:
        normalized = dt.replace(tzinfo=timezone.utc)
    else:
        normalized = dt.astimezone(timezone.utc)
    return normalized.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str | datetime) -> datetime:
    """Parse an ISO-8601 UTC string or datetime into a timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string")
    parsed = datetime.fromisoformat(value.strip())
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _coerce_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise ValidationError(f"{field_name} must be a boolean or 0/1 integer, got {value!r}")


def _validate_enum(value: Any, allowed: tuple[str, ...], field_name: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValidationError(
            f"Invalid {field_name} {value!r}; expected one of {allowed}"
        )
    return value


@dataclass
class FocusProfile:
    """Single editable focus profile configuration."""

    id: int
    name: str
    app_enforcement_mode: str = "MINIMIZE"
    web_whitelist_only: bool = True
    created_at: str = ""

    def __post_init__(self) -> None:
        _validate_enum(self.app_enforcement_mode, APP_ENFORCEMENT_MODES, "app_enforcement_mode")
        self.web_whitelist_only = _coerce_bool(self.web_whitelist_only, "web_whitelist_only")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValidationError("Profile name must be non-empty")
        self.name = self.name.strip()
        self.created_at = "" if self.created_at is None else str(self.created_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "name": self.name,
            "app_enforcement_mode": self.app_enforcement_mode,
            "web_whitelist_only": bool(self.web_whitelist_only),
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FocusProfile:
        return cls(
            id=int(data["id"]),
            name=str(data["name"]),
            app_enforcement_mode=str(data.get("app_enforcement_mode", "MINIMIZE")),
            web_whitelist_only=_coerce_bool(
                data.get("web_whitelist_only", True), "web_whitelist_only"
            ),
            created_at="" if data.get("created_at") is None else str(data.get("created_at")),
        )


@dataclass
class AllowedApp:
    """Whitelisted application rule belonging to a FocusProfile."""

    id: int
    profile_id: int
    display_name: str
    exe_name: str
    exe_path: str = ""
    allow_children: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.display_name, str) or not self.display_name.strip():
            raise ValidationError("display_name must be non-empty")
        if not isinstance(self.exe_name, str) or not self.exe_name.strip():
            raise ValidationError("exe_name must be non-empty")
        self.display_name = self.display_name.strip()
        self.exe_name = self.exe_name.strip()
        self.exe_path = str(self.exe_path or "").strip()
        self.allow_children = _coerce_bool(self.allow_children, "allow_children")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "profile_id": int(self.profile_id),
            "display_name": self.display_name,
            "exe_name": self.exe_name,
            "exe_path": self.exe_path,
            "allow_children": bool(self.allow_children),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AllowedApp:
        return cls(
            id=int(data["id"]),
            profile_id=int(data["profile_id"]),
            display_name=str(data["display_name"]),
            exe_name=str(data["exe_name"]),
            exe_path="" if data.get("exe_path") is None else str(data.get("exe_path")),
            allow_children=_coerce_bool(data.get("allow_children", True), "allow_children"),
        )


@dataclass
class WebRule:
    """ALLOW or BLOCK website rule belonging to a FocusProfile."""

    id: int
    profile_id: int
    pattern: str
    rule_type: str

    def __post_init__(self) -> None:
        if not isinstance(self.pattern, str) or not self.pattern.strip():
            raise ValidationError("pattern must be non-empty")
        self.pattern = self.pattern.strip()
        _validate_enum(self.rule_type, WEB_RULE_TYPES, "rule_type")

    def to_policy_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "pattern": self.pattern,
            "rule_type": self.rule_type,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "profile_id": int(self.profile_id),
            "pattern": self.pattern,
            "rule_type": self.rule_type,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WebRule:
        return cls(
            id=int(data["id"]),
            profile_id=int(data["profile_id"]),
            pattern=str(data["pattern"]),
            rule_type=str(data["rule_type"]),
        )


@dataclass
class FocusSession:
    """Persisted focus session record including lock metadata."""

    id: int
    profile_id: int
    start_time: str
    end_time: str
    lock_type: str = "NONE"
    lock_secret_hash: str = ""
    status: str = "ACTIVE"

    def __post_init__(self) -> None:
        _validate_enum(self.lock_type, LOCK_TYPES, "lock_type")
        _validate_enum(self.status, SESSION_STATUSES, "status")
        self.lock_secret_hash = str(self.lock_secret_hash or "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "profile_id": int(self.profile_id),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "lock_type": self.lock_type,
            "lock_secret_hash": self.lock_secret_hash,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FocusSession:
        return cls(
            id=int(data["id"]),
            profile_id=int(data["profile_id"]),
            start_time=str(data["start_time"]),
            end_time=str(data["end_time"]),
            lock_type=str(data.get("lock_type", "NONE")),
            lock_secret_hash=(
                "" if data.get("lock_secret_hash") is None else str(data.get("lock_secret_hash"))
            ),
            status=str(data.get("status", "ACTIVE")),
        )


@dataclass
class PolicySnapshot:
    """Read-only HTTP /policy contract shared with the Chromium extension."""

    schema_version: int
    generated_at_utc: str
    session_active: bool
    session_id: int | None
    session_end_time_utc: str | None
    remaining_seconds: int
    lock_type: str
    profile_id: int
    profile_name: str
    app_enforcement_mode: str
    web_whitelist_only: bool
    web_rules: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.session_active = _coerce_bool(self.session_active, "session_active")
        self.web_whitelist_only = _coerce_bool(self.web_whitelist_only, "web_whitelist_only")
        _validate_enum(self.lock_type, LOCK_TYPES, "lock_type")
        _validate_enum(self.app_enforcement_mode, APP_ENFORCEMENT_MODES, "app_enforcement_mode")
        self.remaining_seconds = max(0, int(self.remaining_seconds))
        normalized_rules: list[dict[str, Any]] = []
        for rule in self.web_rules:
            if isinstance(rule, WebRule):
                normalized_rules.append(rule.to_policy_dict())
            else:
                rule_type = _validate_enum(rule["rule_type"], WEB_RULE_TYPES, "rule_type")
                pattern = str(rule["pattern"]).strip()
                if not pattern:
                    raise ValidationError("web_rules entry pattern must be non-empty")
                normalized_rules.append(
                    {
                        "id": int(rule["id"]),
                        "pattern": pattern,
                        "rule_type": rule_type,
                    }
                )
        self.web_rules = normalized_rules

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": int(self.schema_version),
            "generated_at_utc": self.generated_at_utc,
            "session_active": bool(self.session_active),
            "session_id": int(self.session_id) if self.session_id is not None else None,
            "session_end_time_utc": self.session_end_time_utc,
            "remaining_seconds": int(self.remaining_seconds),
            "lock_type": self.lock_type,
            "profile_id": int(self.profile_id),
            "profile_name": self.profile_name,
            "app_enforcement_mode": self.app_enforcement_mode,
            "web_whitelist_only": bool(self.web_whitelist_only),
            "web_rules": [dict(r) for r in self.web_rules],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicySnapshot:
        return cls(
            schema_version=int(data["schema_version"]),
            generated_at_utc=str(data["generated_at_utc"]),
            session_active=_coerce_bool(data["session_active"], "session_active"),
            session_id=int(data["session_id"]) if data.get("session_id") is not None else None,
            session_end_time_utc=(
                str(data["session_end_time_utc"])
                if data.get("session_end_time_utc") is not None
                else None
            ),
            remaining_seconds=int(data["remaining_seconds"]),
            lock_type=str(data["lock_type"]),
            profile_id=int(data["profile_id"]),
            profile_name=str(data["profile_name"]),
            app_enforcement_mode=str(data["app_enforcement_mode"]),
            web_whitelist_only=_coerce_bool(data["web_whitelist_only"], "web_whitelist_only"),
            web_rules=list(data.get("web_rules", [])),
        )


@dataclass
class SessionStatus:
    """UI <-> Service IPC and HTTP /status contract (16 exact fields)."""

    service_running: bool
    service_pid: int | None
    is_elevated: bool
    session_active: bool
    session_id: int | None
    status: str
    start_time_utc: str | None
    end_time_utc: str | None
    remaining_seconds: int
    lock_type: str
    app_enforcement_mode: str
    web_whitelist_only: bool
    hosts_status: str
    extension_connected: bool
    last_extension_heartbeat_utc: str | None
    tamper_warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.service_running = _coerce_bool(self.service_running, "service_running")
        self.is_elevated = _coerce_bool(self.is_elevated, "is_elevated")
        self.session_active = _coerce_bool(self.session_active, "session_active")
        self.web_whitelist_only = _coerce_bool(self.web_whitelist_only, "web_whitelist_only")
        self.extension_connected = _coerce_bool(
            self.extension_connected, "extension_connected"
        )
        _validate_enum(self.status, SESSION_DISPLAY_STATUSES, "status")
        _validate_enum(self.lock_type, LOCK_TYPES, "lock_type")
        _validate_enum(self.app_enforcement_mode, APP_ENFORCEMENT_MODES, "app_enforcement_mode")
        _validate_enum(self.hosts_status, HOSTS_STATUSES, "hosts_status")
        self.remaining_seconds = max(0, int(self.remaining_seconds))
        self.tamper_warnings = [str(w) for w in self.tamper_warnings]

    def to_dict(self) -> dict[str, Any]:
        return {
            "service_running": bool(self.service_running),
            "service_pid": int(self.service_pid) if self.service_pid is not None else None,
            "is_elevated": bool(self.is_elevated),
            "session_active": bool(self.session_active),
            "session_id": int(self.session_id) if self.session_id is not None else None,
            "status": self.status,
            "start_time_utc": self.start_time_utc,
            "end_time_utc": self.end_time_utc,
            "remaining_seconds": int(self.remaining_seconds),
            "lock_type": self.lock_type,
            "app_enforcement_mode": self.app_enforcement_mode,
            "web_whitelist_only": bool(self.web_whitelist_only),
            "hosts_status": self.hosts_status,
            "extension_connected": bool(self.extension_connected),
            "last_extension_heartbeat_utc": self.last_extension_heartbeat_utc,
            "tamper_warnings": list(self.tamper_warnings),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SessionStatus:
        return cls(
            service_running=_coerce_bool(data["service_running"], "service_running"),
            service_pid=int(data["service_pid"]) if data.get("service_pid") is not None else None,
            is_elevated=_coerce_bool(data["is_elevated"], "is_elevated"),
            session_active=_coerce_bool(data["session_active"], "session_active"),
            session_id=int(data["session_id"]) if data.get("session_id") is not None else None,
            status=str(data["status"]),
            start_time_utc=(
                str(data["start_time_utc"]) if data.get("start_time_utc") is not None else None
            ),
            end_time_utc=(
                str(data["end_time_utc"]) if data.get("end_time_utc") is not None else None
            ),
            remaining_seconds=int(data["remaining_seconds"]),
            lock_type=str(data["lock_type"]),
            app_enforcement_mode=str(data["app_enforcement_mode"]),
            web_whitelist_only=_coerce_bool(data["web_whitelist_only"], "web_whitelist_only"),
            hosts_status=str(data["hosts_status"]),
            extension_connected=_coerce_bool(
                data["extension_connected"], "extension_connected"
            ),
            last_extension_heartbeat_utc=(
                str(data["last_extension_heartbeat_utc"])
                if data.get("last_extension_heartbeat_utc") is not None
                else None
            ),
            tamper_warnings=list(data.get("tamper_warnings", [])),
        )
