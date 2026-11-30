"""FocusForge Application Lifecycle State Machine (NO SELECTION != SHUTDOWN)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class LifecycleState(str, Enum):
    IDLE = "IDLE"          # App running, no focus session selected
    READY = "READY"        # User configured a focus session
    ACTIVE = "ACTIVE"      # Focus session running & enforcement enabled
    PAUSED = "PAUSED"      # Session temporarily paused (when policy allows)
    STOPPING = "STOPPING"  # Termination & desktop restoration in progress
    STOPPED = "STOPPED"    # Session ended, main app remains available


VALID_TRANSITIONS: dict[LifecycleState, set[LifecycleState]] = {
    LifecycleState.IDLE: {LifecycleState.READY, LifecycleState.ACTIVE},
    LifecycleState.READY: {LifecycleState.IDLE, LifecycleState.ACTIVE},
    LifecycleState.ACTIVE: {LifecycleState.PAUSED, LifecycleState.STOPPING},
    LifecycleState.PAUSED: {LifecycleState.ACTIVE, LifecycleState.STOPPING},
    LifecycleState.STOPPING: {LifecycleState.STOPPED},
    LifecycleState.STOPPED: {LifecycleState.IDLE, LifecycleState.READY, LifecycleState.ACTIVE},
}


class InvalidLifecycleTransitionError(ValueError):
    """Raised when an invalid lifecycle state transition is attempted."""


@dataclass
class LifecycleSnapshot:
    state: LifecycleState
    session_id: Optional[int] = None
    enforcement_enabled: bool = False
    desktop_shell_active: bool = False


class LifecycleManager:
    """Manages FocusForge application lifecycle with strict transition guards."""

    def __init__(self, initial_state: LifecycleState = LifecycleState.IDLE) -> None:
        self._state = initial_state
        self._session_id: Optional[int] = None
        self._desktop_shell_active = False

    @property
    def state(self) -> LifecycleState:
        return self._state

    @property
    def enforcement_enabled(self) -> bool:
        return self._state == LifecycleState.ACTIVE

    @property
    def should_shutdown_on_no_selection(self) -> bool:
        # Core principle: NO SELECTION != SHUTDOWN
        return False

    def transition(
        self,
        target: LifecycleState,
        *,
        session_id: Optional[int] = None,
        desktop_shell_active: Optional[bool] = None,
    ) -> LifecycleSnapshot:
        if target == self._state:
            return self.snapshot()
        allowed = VALID_TRANSITIONS.get(self._state, set())
        if target not in allowed:
            raise InvalidLifecycleTransitionError(
                f"Cannot transition from {self._state.value} to {target.value}"
            )
        self._state = target
        if session_id is not None:
            self._session_id = session_id
        if target in {LifecycleState.IDLE, LifecycleState.STOPPED}:
            self._session_id = None
            self._desktop_shell_active = False
        elif desktop_shell_active is not None:
            self._desktop_shell_active = desktop_shell_active
        return self.snapshot()

    def recover_from_db(self, active_session_id: Optional[int]) -> LifecycleSnapshot:
        """Recover lifecycle state safely after an unexpected restart or crash."""
        if active_session_id is not None:
            self._state = LifecycleState.ACTIVE
            self._session_id = active_session_id
            self._desktop_shell_active = False
        else:
            self._state = LifecycleState.IDLE
            self._session_id = None
            self._desktop_shell_active = False
        return self.snapshot()

    def snapshot(self) -> LifecycleSnapshot:
        return LifecycleSnapshot(
            state=self._state,
            session_id=self._session_id,
            enforcement_enabled=self.enforcement_enabled,
            desktop_shell_active=self._desktop_shell_active,
        )
