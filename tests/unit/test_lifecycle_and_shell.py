"""Unit tests for LifecycleManager and DesktopRestorationManager."""

from __future__ import annotations

from pathlib import Path
import pytest

from focusforge.core.lifecycle import (
    InvalidLifecycleTransitionError,
    LifecycleManager,
    LifecycleState,
)
from focusforge.service.desktop_restorer import DesktopRestorationManager


def test_lifecycle_no_selection_does_not_shutdown() -> None:
    lm = LifecycleManager()
    assert lm.state == LifecycleState.IDLE
    assert lm.enforcement_enabled is False
    assert lm.should_shutdown_on_no_selection is False


def test_lifecycle_full_transitions_and_guards() -> None:
    lm = LifecycleManager()
    lm.transition(LifecycleState.READY)
    lm.transition(LifecycleState.ACTIVE, session_id=1, desktop_shell_active=True)
    assert lm.enforcement_enabled is True
    lm.transition(LifecycleState.PAUSED)
    assert lm.enforcement_enabled is False
    lm.transition(LifecycleState.ACTIVE)
    lm.transition(LifecycleState.STOPPING)
    snap = lm.transition(LifecycleState.STOPPED)
    assert snap.session_id is None
    assert snap.desktop_shell_active is False

    with pytest.raises(InvalidLifecycleTransitionError):
        lm.transition(LifecycleState.PAUSED)


def test_lifecycle_crash_recovery() -> None:
    lm = LifecycleManager()
    snap = lm.recover_from_db(active_session_id=42)
    assert snap.state == LifecycleState.ACTIVE
    assert snap.session_id == 42

    snap_idle = lm.recover_from_db(active_session_id=None)
    assert snap_idle.state == LifecycleState.IDLE


def test_desktop_restoration_idempotent(tmp_path: Path) -> None:
    restorer = DesktopRestorationManager(state_path=tmp_path / "restore.json")
    s1 = restorer.activate_focus_shell()
    assert s1.shell_active is True
    assert s1.modified_by_focusforge is True

    r1 = restorer.restore()
    assert r1.shell_active is False
    assert r1.modified_by_focusforge is False

    # Idempotent second restore
    r2 = restorer.restore()
    assert r2.shell_active is False
