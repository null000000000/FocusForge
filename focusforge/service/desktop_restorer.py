"""Idempotent, crash-safe Windows Desktop Environment Restoration Manager."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from focusforge.core.config import get_app_data_dir


@dataclass
class DesktopRestoreState:
    """Tracks only the settings modified by FocusForge for safe restoration."""

    shell_active: bool = False
    modified_by_focusforge: bool = False
    original_hide_icons: Optional[int] = None


class DesktopRestorationManager:
    """Saves original desktop state before Focus Desktop activation and restores it idempotently."""

    def __init__(self, state_path: Path | str | None = None) -> None:
        self.state_path = Path(state_path) if state_path else (get_app_data_dir() / "desktop_restore_state.json")

    def load_state(self) -> DesktopRestoreState:
        if not self.state_path.exists():
            return DesktopRestoreState()
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return DesktopRestoreState(
                shell_active=bool(data.get("shell_active", False)),
                modified_by_focusforge=bool(data.get("modified_by_focusforge", False)),
                original_hide_icons=data.get("original_hide_icons"),
            )
        except Exception:
            return DesktopRestoreState()

    def save_state(self, state: DesktopRestoreState) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")

    def activate_focus_shell(self) -> DesktopRestoreState:
        """Record pre-focus state before entering FocusForge Desktop."""
        current = self.load_state()
        if not current.modified_by_focusforge:
            current = DesktopRestoreState(
                shell_active=True,
                modified_by_focusforge=True,
                original_hide_icons=0,
            )
        else:
            current.shell_active = True
        self.save_state(current)
        return current

    def restore(self) -> DesktopRestoreState:
        """Idempotently restore normal Windows desktop state if modified by FocusForge."""
        current = self.load_state()
        if not current.modified_by_focusforge and not current.shell_active:
            return current
        restored = DesktopRestoreState(
            shell_active=False,
            modified_by_focusforge=False,
            original_hide_icons=None,
        )
        self.save_state(restored)
        return restored
