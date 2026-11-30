"""PowerShell syntax & safety guardrail tests for scripts/*.ps1."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
EXPECTED_SCRIPTS = (
    "start_daemon.ps1",
    "start_ui.ps1",
    "register_service.ps1",
    "unregister_service.ps1",
)


@pytest.mark.parametrize("script_name", EXPECTED_SCRIPTS)
def test_powershell_scripts_parse_cleanly_and_follow_guardrails(script_name: str) -> None:
    script_path = SCRIPTS_DIR / script_name
    assert script_path.exists(), f"Missing script: {script_path}"

    ps_command = (
        "$errors = $null; $tokens = $null; "
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{str(script_path)}', [ref]$tokens, [ref]$errors); "
        "if ($errors -and $errors.Count -gt 0) { "
        "  $errors | ForEach-Object { Write-Error $_.Message }; exit 1 "
        "} "
        "Write-Output 'PARSE_OK'"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_command],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"{script_name} parse failed: {proc.stderr}\n{proc.stdout}"
    assert "PARSE_OK" in proc.stdout

    content = script_path.read_text(encoding="utf-8")
    lowered = content.lower()
    assert "set-executionpolicy" not in lowered
    assert "sc.exe create" not in lowered


def test_register_and_start_scripts_contain_expected_lifecycle_contracts() -> None:
    reg = (SCRIPTS_DIR / "register_service.ps1").read_text(encoding="utf-8")
    assert "ONLOGON" in reg
    assert "HIGHEST" in reg.upper()
    assert "-Elevated" in reg
    assert "WorkingDirectory" in reg
    assert "focusforge.service.daemon" in reg

    unreg = (SCRIPTS_DIR / "unregister_service.ps1").read_text(encoding="utf-8")
    assert "Get-ScheduledTask" in unreg
    assert "Unregister-ScheduledTask" in unreg

    start_daemon = (SCRIPTS_DIR / "start_daemon.ps1").read_text(encoding="utf-8")
    assert "pythonw.exe" in start_daemon
    assert "focusforge.service.daemon" in start_daemon
    assert "WorkingDirectory" in start_daemon

    start_ui = (SCRIPTS_DIR / "start_ui.ps1").read_text(encoding="utf-8")
    assert "start_daemon.ps1" in start_ui
    assert "focusforge.ui.app" in start_ui
    assert "WorkingDirectory" in start_ui
