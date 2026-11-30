"""Isolated unit tests for focusforge.service.hosts_enforcer (never touches system hosts)."""

from __future__ import annotations

import os
from pathlib import Path
import stat

from focusforge.core.models import WebRule
from focusforge.service.hosts_enforcer import HostsEnforcer, MANAGED_MARKER


def _rule(pattern: str, rule_type: str = "BLOCK") -> WebRule:
    return WebRule(id=1, profile_id=1, pattern=pattern, rule_type=rule_type)


def test_hosts_apply_creates_clean_backup_and_preserves_newlines(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    backup_dir = tmp_path / "data"
    # Intentionally omit trailing newline to verify clean separation
    hosts.write_text("127.0.0.1 localhost\n::1 localhost", encoding="utf-8")

    enforcer = HostsEnforcer(hosts_path=hosts, backup_dir=backup_dir)
    result = enforcer.apply(
        [
            _rule("youtube.com", "BLOCK"),
            _rule("github.com", "ALLOW"),
            _rule("*.reddit.com", "BLOCK"),
            _rule("x.com/home", "BLOCK"),
            _rule("localhost", "BLOCK"),
            _rule("127.0.0.1", "BLOCK"),
            _rule("Reddit.COM.", "BLOCK"),
        ]
    )

    assert result["status"] == "APPLIED"
    assert enforcer.status == "APPLIED"
    assert result["domains"] == ["reddit.com", "youtube.com"]

    backup_file = backup_dir / "hosts.focusforge.bak"
    assert backup_file.exists()
    assert backup_file.read_text(encoding="utf-8") == "127.0.0.1 localhost\n::1 localhost"

    lines = hosts.read_text(encoding="utf-8").splitlines()
    assert "::1 localhost" in lines
    assert f"127.0.0.1 reddit.com {MANAGED_MARKER}" in lines
    assert f"127.0.0.1 youtube.com {MANAGED_MARKER}" in lines
    assert all("github.com" not in ln for ln in lines)


def test_hosts_backup_is_never_poisoned_by_managed_lines(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    backup = tmp_path / "hosts.focusforge.bak"
    hosts.write_text(
        f"127.0.0.1 localhost\n127.0.0.1 youtube.com {MANAGED_MARKER}\n",
        encoding="utf-8",
    )

    enforcer = HostsEnforcer(hosts_path=hosts, backup_path=backup)
    enforcer.apply([_rule("youtube.com", "BLOCK")])
    assert not backup.exists()


def test_hosts_verify_and_restore_detects_tampering_and_restores(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    backup = tmp_path / "hosts.focusforge.bak"
    hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    rules = [_rule("youtube.com", "BLOCK"), _rule("twitch.tv", "BLOCK")]
    enforcer = HostsEnforcer(hosts_path=hosts, backup_path=backup)
    enforcer.apply(rules)

    # Clean check
    clean_res = enforcer.verify_and_restore(rules)
    assert clean_res["tampered"] is False
    assert clean_res["restored"] is False
    assert clean_res["status"] == "APPLIED"

    # Simulate user commenting out a managed line & deleting the other
    hosts.write_text(
        f"127.0.0.1 localhost\n#127.0.0.1 youtube.com {MANAGED_MARKER}\n",
        encoding="utf-8",
    )
    tamper_res = enforcer.verify_and_restore(rules)
    assert tamper_res["tampered"] is True
    assert tamper_res["restored"] is True
    assert tamper_res["status"] == "APPLIED"

    updated_lines = hosts.read_text(encoding="utf-8").splitlines()
    assert f"127.0.0.1 twitch.tv {MANAGED_MARKER}" in updated_lines
    assert f"127.0.0.1 youtube.com {MANAGED_MARKER}" in updated_lines
    assert not any(ln.lstrip().startswith("#") and MANAGED_MARKER in ln for ln in updated_lines)

    # Simulate deleted hosts file during active session
    hosts.unlink()
    missing_res = enforcer.verify_and_restore(rules)
    assert missing_res["tampered"] is True
    assert missing_res["restored"] is True
    assert "127.0.0.1 localhost" in hosts.read_text(encoding="utf-8")
    assert f"127.0.0.1 youtube.com {MANAGED_MARKER}" in hosts.read_text(encoding="utf-8")


def test_hosts_remove_cleans_managed_lines_and_handles_missing_file(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    backup = tmp_path / "hosts.focusforge.bak"

    # Missing file should cleanly return INACTIVE
    enforcer = HostsEnforcer(hosts_path=hosts, backup_path=backup)
    res_missing = enforcer.remove()
    assert res_missing["status"] == "INACTIVE"
    assert res_missing["removed"] is False

    hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    enforcer.apply([_rule("youtube.com", "BLOCK")])
    res_removed = enforcer.remove()
    assert res_removed["status"] == "INACTIVE"
    assert res_removed["removed"] is True
    assert MANAGED_MARKER not in hosts.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in hosts.read_text(encoding="utf-8")


def test_hosts_readonly_returns_unavailable_no_admin(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    backup = tmp_path / "hosts.focusforge.bak"
    hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    os.chmod(hosts, stat.S_IREAD)
    try:
        enforcer = HostsEnforcer(hosts_path=hosts, backup_path=backup)
        rules = [_rule("youtube.com", "BLOCK")]

        r_apply = enforcer.apply(rules)
        assert r_apply["status"] == "UNAVAILABLE_NO_ADMIN"
        assert enforcer.status == "UNAVAILABLE_NO_ADMIN"

        r_verify = enforcer.verify_and_restore(rules)
        assert r_verify["status"] == "UNAVAILABLE_NO_ADMIN"

        r_remove = enforcer.remove()
        assert r_remove["status"] == "UNAVAILABLE_NO_ADMIN"
    finally:
        os.chmod(hosts, stat.S_IREAD | stat.S_IWRITE)
