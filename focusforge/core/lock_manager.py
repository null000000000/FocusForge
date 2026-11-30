"""Session lock secret hashing, challenge generation, and unlock evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import secrets

from focusforge.core.models import FocusSession, LOCK_TYPES, parse_utc

PBKDF2_ALGORITHM = "sha256"
PBKDF2_ITERATIONS = 200_000
SALT_BYTES = 16
HASH_SCHEME = "pbkdf2_sha256"

# Unambiguous alphanumeric alphabet (excludes 0, O, o, 1, I, l)
CHALLENGE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
DEFAULT_CHALLENGE_LENGTH = 24


@dataclass(frozen=True)
class LockPreparation:
    """Result of preparing lock metadata prior to persisting a FocusSession."""

    lock_type: str
    lock_secret_hash: str
    generated_secret: str | None


@dataclass(frozen=True)
class UnlockDecision:
    """Result of evaluating whether an active session can be unlocked or expired."""

    allowed: bool
    target_status: str | None
    reason: str
    remaining_seconds: int


def generate_random_challenge(length: int = DEFAULT_CHALLENGE_LENGTH) -> str:
    """Generate a high-entropy random unlock challenge using an unambiguous alphabet."""
    if not isinstance(length, int) or isinstance(length, bool) or length < 8:
        raise ValueError("Challenge length must be an integer >= 8")
    return "".join(secrets.choice(CHALLENGE_ALPHABET) for _ in range(length))


def hash_secret(secret: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a lock secret using PBKDF2-HMAC-SHA256 with a 16-byte random salt."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("Lock secret must be a non-empty, non-whitespace string")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations <= 0:
        raise ValueError("PBKDF2 iterations must be a positive integer")
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(PBKDF2_ALGORITHM, secret.encode("utf-8"), salt, iterations)
    return f"{HASH_SCHEME}${iterations}${salt.hex()}${digest.hex()}"


def verify_secret(secret: str, stored_hash: str) -> bool:
    """Verify a candidate secret against a stored PBKDF2-SHA256 hash in constant time."""
    if not isinstance(secret, str) or not secret or not isinstance(stored_hash, str) or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4:
        return False
    scheme, iter_str, salt_hex, digest_hex = parts
    if scheme != HASH_SCHEME:
        return False
    try:
        iterations = int(iter_str)
        if iterations <= 0:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False

    actual = hashlib.pbkdf2_hmac(PBKDF2_ALGORITHM, secret.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def prepare_session_lock(lock_type: str, lock_secret: str | None = None) -> LockPreparation:
    """Validate lock_type and prepare hashed secret metadata for a new session."""
    if lock_type not in LOCK_TYPES:
        raise ValueError(f"Invalid lock_type {lock_type!r}; expected one of {LOCK_TYPES}")

    if lock_type in ("NONE", "TIMER"):
        return LockPreparation(lock_type=lock_type, lock_secret_hash="", generated_secret=None)

    # RANDOM_TEXT
    if lock_secret is None or lock_secret == "":
        generated = generate_random_challenge()
        return LockPreparation(
            lock_type="RANDOM_TEXT",
            lock_secret_hash=hash_secret(generated),
            generated_secret=generated,
        )

    if not isinstance(lock_secret, str) or not lock_secret.strip():
        raise ValueError("Custom lock_secret cannot be whitespace-only")

    return LockPreparation(
        lock_type="RANDOM_TEXT",
        lock_secret_hash=hash_secret(lock_secret),
        generated_secret=None,
    )


def is_session_expired(session: FocusSession, now: datetime | None = None) -> bool:
    """Return True if now >= session.end_time in UTC."""
    now_utc = parse_utc(now) if now is not None else datetime.now(timezone.utc)
    end_utc = parse_utc(session.end_time)
    return now_utc >= end_utc


def is_session_locked(session: FocusSession | None, now: datetime | None = None) -> bool:
    """Return True iff session is ACTIVE, unexpired, and locked (TIMER or RANDOM_TEXT)."""
    if session is None or session.status != "ACTIVE":
        return False
    if is_session_expired(session, now=now):
        return False
    return session.lock_type in ("TIMER", "RANDOM_TEXT")


def evaluate_unlock(
    session: FocusSession,
    secret: str | None = None,
    now: datetime | None = None,
) -> UnlockDecision:
    """Evaluate unlock or restart-safe expiration for a FocusSession."""
    if session.status != "ACTIVE":
        return UnlockDecision(
            allowed=False,
            target_status=None,
            reason="SESSION_NOT_ACTIVE",
            remaining_seconds=0,
        )

    now_utc = parse_utc(now) if now is not None else datetime.now(timezone.utc)
    end_utc = parse_utc(session.end_time)
    remaining = max(0, int((end_utc - now_utc).total_seconds()))

    if now_utc >= end_utc:
        return UnlockDecision(
            allowed=True,
            target_status="COMPLETED",
            reason="EXPIRED",
            remaining_seconds=0,
        )

    if session.lock_type == "NONE":
        return UnlockDecision(
            allowed=True,
            target_status="UNLOCKED",
            reason="NONE_LOCK",
            remaining_seconds=remaining,
        )

    if session.lock_type == "TIMER":
        return UnlockDecision(
            allowed=False,
            target_status=None,
            reason="TIMER_LOCKED",
            remaining_seconds=remaining,
        )

    if session.lock_type == "RANDOM_TEXT":
        if secret is not None and verify_secret(secret, session.lock_secret_hash):
            return UnlockDecision(
                allowed=True,
                target_status="UNLOCKED",
                reason="SECRET_VERIFIED",
                remaining_seconds=remaining,
            )
        return UnlockDecision(
            allowed=False,
            target_status=None,
            reason="INVALID_SECRET",
            remaining_seconds=remaining,
        )

    return UnlockDecision(
        allowed=False,
        target_status=None,
        reason="INVALID_LOCK_TYPE",
        remaining_seconds=remaining,
    )


# Compatibility aliases
generate_random_lock_text = generate_random_challenge
hash_lock_secret = hash_secret
verify_lock_secret = verify_secret
