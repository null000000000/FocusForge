"""Unit tests for focusforge.core.lock_manager."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from focusforge.core.lock_manager import (
    CHALLENGE_ALPHABET,
    PBKDF2_ITERATIONS,
    evaluate_unlock,
    generate_random_challenge,
    hash_secret,
    is_session_expired,
    is_session_locked,
    prepare_session_lock,
    verify_secret,
)
from focusforge.core.models import FocusSession, format_utc, parse_utc


def _make_session(
    *,
    lock_type: str = "NONE",
    lock_secret_hash: str = "",
    status: str = "ACTIVE",
    start: datetime | None = None,
    duration_seconds: int = 300,
) -> FocusSession:
    start_dt = start or datetime(2026, 11, 30, 5, 0, 0, tzinfo=timezone.utc)
    end_dt = start_dt + timedelta(seconds=duration_seconds)
    return FocusSession(
        id=1,
        profile_id=1,
        start_time=format_utc(start_dt),
        end_time=format_utc(end_dt),
        lock_type=lock_type,
        lock_secret_hash=lock_secret_hash,
        status=status,
    )


def test_generate_random_challenge_entropy_and_alphabet() -> None:
    c1 = generate_random_challenge()
    c2 = generate_random_challenge()
    assert len(c1) == 24
    assert c1 != c2
    assert set(c1).issubset(set(CHALLENGE_ALPHABET))
    for ambiguous in ("0", "O", "o", "1", "I", "l"):
        assert ambiguous not in CHALLENGE_ALPHABET

    with pytest.raises(ValueError):
        generate_random_challenge(7)


def test_hash_and_verify_secret_pbkdf2_salted() -> None:
    assert PBKDF2_ITERATIONS == 200_000
    h1 = hash_secret("MyFocusKey!99")
    h2 = hash_secret("MyFocusKey!99")
    assert h1.startswith("pbkdf2_sha256$200000$")
    assert h1 != h2  # unique random 16-byte salts
    assert len(h1.split("$")[2]) == 32  # 16 bytes hex

    assert verify_secret("MyFocusKey!99", h1) is True
    assert verify_secret("myfocuskey!99", h1) is False
    assert verify_secret("MyFocusKey!99 ", h1) is False
    assert verify_secret("", h1) is False
    assert verify_secret("MyFocusKey!99", "not-a-valid-hash") is False
    assert verify_secret("MyFocusKey!99", "pbkdf2_sha256$0$aa$bb") is False
    assert verify_secret("MyFocusKey!99", "pbkdf2_sha256$10$zzzz$bb") is False

    with pytest.raises(ValueError):
        hash_secret("")
    with pytest.raises(ValueError):
        hash_secret("   ")


def test_prepare_session_lock_modes() -> None:
    p_none = prepare_session_lock("NONE")
    assert p_none.lock_type == "NONE"
    assert p_none.lock_secret_hash == ""
    assert p_none.generated_secret is None

    p_timer = prepare_session_lock("TIMER")
    assert p_timer.lock_type == "TIMER"
    assert p_timer.lock_secret_hash == ""
    assert p_timer.generated_secret is None

    p_rand_auto = prepare_session_lock("RANDOM_TEXT")
    assert p_rand_auto.generated_secret is not None
    assert len(p_rand_auto.generated_secret) == 24
    assert verify_secret(p_rand_auto.generated_secret, p_rand_auto.lock_secret_hash) is True

    p_rand_custom = prepare_session_lock("RANDOM_TEXT", "CustomChallenge123")
    assert p_rand_custom.generated_secret is None
    assert verify_secret("CustomChallenge123", p_rand_custom.lock_secret_hash) is True

    with pytest.raises(ValueError):
        prepare_session_lock("RANDOM_TEXT", "   ")
    with pytest.raises(ValueError):
        prepare_session_lock("INVALID")


def test_evaluate_unlock_and_restart_safe_expiration() -> None:
    t0 = datetime(2026, 11, 30, 5, 0, 0, tzinfo=timezone.utc)

    # NONE unlocks early
    s_none = _make_session(lock_type="NONE", start=t0, duration_seconds=300)
    assert is_session_locked(s_none, now=t0 + timedelta(seconds=10)) is False
    dec_none = evaluate_unlock(s_none, now=t0 + timedelta(seconds=10))
    assert dec_none.allowed is True
    assert dec_none.target_status == "UNLOCKED"
    assert dec_none.reason == "NONE_LOCK"
    assert dec_none.remaining_seconds == 290

    # TIMER blocks early, expires at end_time -> COMPLETED
    s_timer = _make_session(lock_type="TIMER", start=t0, duration_seconds=300)
    assert is_session_locked(s_timer, now=t0 + timedelta(seconds=100)) is True
    dec_early = evaluate_unlock(s_timer, now=t0 + timedelta(seconds=100))
    assert dec_early.allowed is False
    assert dec_early.target_status is None
    assert dec_early.reason == "TIMER_LOCKED"
    assert dec_early.remaining_seconds == 200

    assert is_session_expired(s_timer, now=t0 + timedelta(seconds=300)) is True
    assert is_session_locked(s_timer, now=t0 + timedelta(seconds=300)) is False
    dec_expired = evaluate_unlock(s_timer, now=t0 + timedelta(seconds=300))
    assert dec_expired.allowed is True
    assert dec_expired.target_status == "COMPLETED"
    assert dec_expired.reason == "EXPIRED"
    assert dec_expired.remaining_seconds == 0

    # RANDOM_TEXT requires exact secret before expiry, auto-completes after expiry
    prep = prepare_session_lock("RANDOM_TEXT")
    assert prep.generated_secret is not None
    s_rand = _make_session(
        lock_type="RANDOM_TEXT",
        lock_secret_hash=prep.lock_secret_hash,
        start=t0,
        duration_seconds=300,
    )
    assert is_session_locked(s_rand, now=t0 + timedelta(seconds=5)) is True

    dec_wrong = evaluate_unlock(s_rand, secret="nope", now=t0 + timedelta(seconds=5))
    assert dec_wrong.allowed is False
    assert dec_wrong.reason == "INVALID_SECRET"

    dec_right = evaluate_unlock(s_rand, secret=prep.generated_secret, now=t0 + timedelta(seconds=5))
    assert dec_right.allowed is True
    assert dec_right.target_status == "UNLOCKED"
    assert dec_right.reason == "SECRET_VERIFIED"

    dec_rand_expired = evaluate_unlock(s_rand, secret=None, now=t0 + timedelta(seconds=301))
    assert dec_rand_expired.allowed is True
    assert dec_rand_expired.target_status == "COMPLETED"
    assert dec_rand_expired.reason == "EXPIRED"

    # Non-active session
    s_done = _make_session(status="COMPLETED", start=t0, duration_seconds=300)
    dec_done = evaluate_unlock(s_done, now=t0 + timedelta(seconds=10))
    assert dec_done.allowed is False
    assert dec_done.reason == "SESSION_NOT_ACTIVE"


def test_parse_utc_formats() -> None:
    dt_z = parse_utc("2026-11-30T05:00:00Z")
    dt_offset = parse_utc("2026-11-30T07:00:00+02:00")
    dt_naive = parse_utc("2026-11-30T05:00:00")
    assert dt_z == dt_offset == dt_naive
    assert dt_z.tzinfo == timezone.utc

    with pytest.raises(ValueError):
        parse_utc("")
    with pytest.raises(ValueError):
        parse_utc("not-a-timestamp")
