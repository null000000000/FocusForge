"""Central configuration constants and path helpers for FocusForge."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "FocusForge"
DB_FILENAME = "focusforge.db"
HOSTS_BACKUP_FILENAME = "hosts.focusforge.bak"

DEFAULT_API_HOST = "127.0.0.1"
DEFAULT_API_PORT = 48921
DEFAULT_API_BASE_URL = f"http://{DEFAULT_API_HOST}:{DEFAULT_API_PORT}"
DEFAULT_PIPE_NAME = r"\\.\pipe\FocusForgeIPC"
IPC_SCHEMA_VERSION = 1

DEFAULT_SESSION_DURATION_SECONDS = 10800  # 3 hours (03:00:00)
MIN_SESSION_DURATION_SECONDS = 1
MAX_SESSION_DURATION_SECONDS = 7 * 86400  # 7 days

# Lowercase process executable names that must never be FORCE_CLOSEd.
# FocusForge's own dynamic PIDs are protected at runtime by AppEnforcer.
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "lsm.exe",
        "svchost.exe",
        "winlogon.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "ctfmon.exe",
        "conhost.exe",
        "explorer.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "searchhost.exe",
        "searchapp.exe",
        "textinputhost.exe",
        "runtimebroker.exe",
        "applicationframehost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "dllhost.exe",
        "taskhostw.exe",
        "securityhealthservice.exe",
        "msmpeng.exe",
        "focusforge.exe",
        "focusforge-ui.exe",
        "focusforge-service.exe",
    }
)

DEFAULT_PROFILE_NAME = "Default Deep Work"

# (display_name, exe_name, exe_path, allow_children)
# explorer.exe MUST have allow_children=False so user-launched apps are not transitively allowed.
DEFAULT_ALLOWED_APPS: tuple[tuple[str, str, str, bool], ...] = (
    ("Visual Studio Code", "Code.exe", "", True),
    ("Antigravity", "Antigravity.exe", "", True),
    ("Obsidian", "Obsidian.exe", "", True),
    ("Brave Browser", "brave.exe", "", True),
    ("Google Chrome", "chrome.exe", "", True),
    ("Microsoft Edge", "msedge.exe", "", True),
    ("Windows Explorer", "explorer.exe", "", False),
)

# (pattern, rule_type)
DEFAULT_WEB_RULES: tuple[tuple[str, str], ...] = (
    ("github.com", "ALLOW"),
    ("docs.github.com", "ALLOW"),
    ("developer.mozilla.org", "ALLOW"),
    ("stackoverflow.com", "ALLOW"),
    ("portswigger.net", "ALLOW"),
    ("academy.hackthebox.com", "ALLOW"),
    ("tryhackme.com", "ALLOW"),
)


def get_app_data_dir(override: str | Path | None = None) -> Path:
    """Resolve the FocusForge local application data directory."""
    if override is not None:
        return Path(override)
    env_dir = os.environ.get("FOCUSFORGE_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / APP_NAME
    return Path.home() / "AppData" / "Local" / APP_NAME


def get_default_db_path(override: str | Path | None = None) -> Path:
    """Resolve the SQLite database path."""
    if override is not None:
        return Path(override)
    env_db = os.environ.get("FOCUSFORGE_DB_PATH")
    if env_db:
        return Path(env_db)
    return get_app_data_dir() / DB_FILENAME


def get_hosts_backup_path(data_dir: str | Path | None = None) -> Path:
    """Resolve the backup path for the Windows hosts file."""
    return get_app_data_dir(data_dir) / HOSTS_BACKUP_FILENAME
