"""Windows hosts file fallback enforcer with safe backup, integrity restore, and cleanup."""

from __future__ import annotations

import errno
import ipaddress
import os
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from focusforge.core.config import HOSTS_BACKUP_FILENAME, get_hosts_backup_path
from focusforge.core.models import HOSTS_STATUSES, WebRule

DEFAULT_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
MANAGED_MARKER = "# FocusForge-Managed"

# Legacy block markers preserved for backward compatibility with existing unit checks
MARKER_START = "# >>> FocusForge-Managed START"
MARKER_END = "# <<< FocusForge-Managed END"

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_DISALLOWED_CHARS = set("*?/#:@ \t\r\n")


def _is_permission_error(exc: BaseException) -> bool:
    if isinstance(exc, PermissionError):
        return True
    winerr = getattr(exc, "winerror", None)
    err_no = getattr(exc, "errno", None)
    return winerr == 5 or err_no in (errno.EACCES, errno.EPERM)


def _is_valid_hosts_domain(candidate: str) -> bool:
    if not candidate or candidate == "localhost":
        return False
    if any(ch in _DISALLOWED_CHARS for ch in candidate):
        return False
    try:
        ipaddress.ip_address(candidate)
        return False
    except ValueError:
        pass
    return bool(_DOMAIN_RE.match(candidate))


class HostsEnforcer:
    """Safely manages # FocusForge-Managed lines in a hosts file without poisoning backups."""

    def __init__(
        self,
        hosts_path: str | Path | None = None,
        backup_path: str | Path | None = None,
        *,
        backup_dir: str | Path | None = None,
        data_dir: str | Path | None = None,
    ) -> None:
        if hosts_path is not None:
            self.hosts_path = Path(hosts_path)
        elif os.environ.get("FOCUSFORGE_HOSTS_PATH"):
            self.hosts_path = Path(os.environ["FOCUSFORGE_HOSTS_PATH"])
        else:
            self.hosts_path = DEFAULT_HOSTS_PATH

        if backup_path is not None:
            self.backup_path = Path(backup_path)
        elif backup_dir is not None or data_dir is not None:
            self.backup_path = Path(backup_dir or data_dir) / HOSTS_BACKUP_FILENAME  # type: ignore[arg-type]
        else:
            self.backup_path = get_hosts_backup_path()

        self.status: str = "INACTIVE"
        assert self.status in HOSTS_STATUSES

    @staticmethod
    def extract_block_domains(
        rules: Iterable[WebRule | Mapping[str, Any] | str],
    ) -> list[str]:
        """Extract valid, unique, sorted DNS hostnames from BLOCK rules."""
        domains: set[str] = set()
        for item in rules:
            if isinstance(item, WebRule):
                if item.rule_type != "BLOCK":
                    continue
                raw = item.pattern
            elif isinstance(item, Mapping):
                if item.get("rule_type") != "BLOCK":
                    continue
                raw = str(item.get("pattern") or "")
            elif isinstance(item, str):
                raw = item
            else:
                continue

            candidate = raw.strip().lower().rstrip(".")
            if _is_valid_hosts_domain(candidate):
                domains.add(candidate)
        return sorted(domains)

    @staticmethod
    def _strip_managed_lines(text: str) -> list[str]:
        """Strip all FocusForge-managed lines (active, commented-out, or legacy block)."""
        out: list[str] = []
        inside_legacy_block = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped == MARKER_START:
                inside_legacy_block = True
                continue
            if stripped == MARKER_END:
                inside_legacy_block = False
                continue
            if inside_legacy_block:
                continue
            if MANAGED_MARKER in line:
                continue
            out.append(line)
        return out

    @staticmethod
    def _compose_hosts_text(base_lines: list[str], domains: list[str]) -> str:
        lines = list(base_lines)
        for domain in domains:
            lines.append(f"127.0.0.1 {domain} {MANAGED_MARKER}")
        if not lines:
            return ""
        return "\n".join(lines) + "\n"

    def ensure_clean_backup(self) -> bool:
        """Create hosts.focusforge.bak only if hosts exists and is clean of managed markers."""
        if self.backup_path.exists() or not self.hosts_path.exists():
            return False
        text = self.hosts_path.read_text(encoding="utf-8", errors="replace")
        if MANAGED_MARKER in text or MARKER_START in text:
            return False
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        self.backup_path.write_text(text, encoding="utf-8")
        return True

    def apply(
        self,
        rules: Iterable[WebRule | Mapping[str, Any] | str] = (),
    ) -> dict[str, Any]:
        """Back up clean hosts and write one 127.0.0.1 <domain> # FocusForge-Managed line per BLOCK domain."""
        domains = self.extract_block_domains(rules)
        try:
            self.ensure_clean_backup()
            existing = (
                self.hosts_path.read_text(encoding="utf-8", errors="replace")
                if self.hosts_path.exists()
                else ""
            )
            base_lines = self._strip_managed_lines(existing)
            new_text = self._compose_hosts_text(base_lines, domains)
            self.hosts_path.parent.mkdir(parents=True, exist_ok=True)
            self.hosts_path.write_text(new_text, encoding="utf-8")
            self.status = "APPLIED" if domains else "INACTIVE"
            return {
                "status": self.status,
                "domains": domains,
                "applied_count": len(domains),
                "tampered": False,
                "restored": False,
            }
        except OSError as exc:
            self.status = "UNAVAILABLE_NO_ADMIN" if _is_permission_error(exc) else "ERROR"
            return {
                "status": self.status,
                "domains": domains,
                "applied_count": 0,
                "tampered": False,
                "restored": False,
                "error": str(exc),
            }

    apply_rules = apply

    def verify_and_restore(
        self,
        rules: Iterable[WebRule | Mapping[str, Any] | str] = (),
    ) -> dict[str, Any]:
        """Verify managed hosts lines match expected BLOCK domains, restoring cleanly if tampered."""
        domains = self.extract_block_domains(rules)
        expected_lines = [f"127.0.0.1 {d} {MANAGED_MARKER}" for d in domains]

        try:
            if not self.hosts_path.exists():
                if not domains:
                    self.status = "INACTIVE"
                    return {
                        "status": self.status,
                        "tampered": False,
                        "restored": False,
                        "domains": domains,
                    }
                base_lines: list[str] = []
                if self.backup_path.exists():
                    bak_text = self.backup_path.read_text(encoding="utf-8", errors="replace")
                    base_lines = self._strip_managed_lines(bak_text)
                new_text = self._compose_hosts_text(base_lines, domains)
                self.hosts_path.parent.mkdir(parents=True, exist_ok=True)
                self.hosts_path.write_text(new_text, encoding="utf-8")
                self.status = "APPLIED"
                return {
                    "status": self.status,
                    "tampered": True,
                    "restored": True,
                    "domains": domains,
                }

            text = self.hosts_path.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            active_managed = [
                " ".join(ln.split())
                for ln in lines
                if MANAGED_MARKER in ln and not ln.lstrip().startswith("#")
            ]
            commented_managed = [
                ln for ln in lines if MANAGED_MARKER in ln and ln.lstrip().startswith("#")
            ]
            is_clean = (
                not commented_managed
                and sorted(active_managed) == sorted(expected_lines)
                and len(active_managed) == len(expected_lines)
            )
            if is_clean:
                self.status = "APPLIED" if domains else "INACTIVE"
                return {
                    "status": self.status,
                    "tampered": False,
                    "restored": False,
                    "domains": domains,
                }

            base_lines = self._strip_managed_lines(text)
            new_text = self._compose_hosts_text(base_lines, domains)
            self.hosts_path.write_text(new_text, encoding="utf-8")
            self.status = "APPLIED" if domains else "INACTIVE"
            return {
                "status": self.status,
                "tampered": True,
                "restored": True,
                "domains": domains,
            }
        except OSError as exc:
            self.status = "UNAVAILABLE_NO_ADMIN" if _is_permission_error(exc) else "ERROR"
            return {
                "status": self.status,
                "tampered": True,
                "restored": False,
                "domains": domains,
                "error": str(exc),
            }

    def remove(self) -> dict[str, Any]:
        """Remove all FocusForge-managed lines while verifying write access if hosts exists."""
        if not self.hosts_path.exists():
            self.status = "INACTIVE"
            return {"status": self.status, "removed": False}

        try:
            with open(self.hosts_path, "r+", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
                if MANAGED_MARKER not in text and MARKER_START not in text and MARKER_END not in text:
                    self.status = "INACTIVE"
                    return {"status": self.status, "removed": False}

                base_lines = self._strip_managed_lines(text)
                new_text = ("\n".join(base_lines) + "\n") if base_lines else ""
                fh.seek(0)
                fh.write(new_text)
                fh.truncate()
            self.status = "INACTIVE"
            return {"status": self.status, "removed": True}
        except OSError as exc:
            self.status = "UNAVAILABLE_NO_ADMIN" if _is_permission_error(exc) else "ERROR"
            return {"status": self.status, "removed": False, "error": str(exc)}

    cleanup = remove

    # ------------------------------------------------------------------
    # Legacy prototype methods preserved for tests/unit/test_service.py
    # ------------------------------------------------------------------
    def apply_blocked_domains(self, domains: Iterable[str]) -> str:
        clean_domains = sorted(
            {
                d.strip().lower().rstrip(".")
                for d in domains
                if isinstance(d, str) and _is_valid_hosts_domain(d.strip().lower().rstrip("."))
            }
        )
        if not clean_domains:
            return self.restore()

        try:
            self.ensure_clean_backup()
            existing = (
                self.hosts_path.read_text(encoding="utf-8", errors="replace")
                if self.hosts_path.exists()
                else ""
            )
            base = "\n".join(self._strip_managed_lines(existing)).rstrip()
            block_lines = [MARKER_START]
            for dom in clean_domains:
                block_lines.append(f"127.0.0.1 {dom}")
                if not dom.startswith("www."):
                    block_lines.append(f"127.0.0.1 www.{dom}")
            block_lines.append(MARKER_END)
            new_content = (base + "\n\n" + "\n".join(block_lines) + "\n").lstrip("\n")
            self.hosts_path.parent.mkdir(parents=True, exist_ok=True)
            self.hosts_path.write_text(new_content, encoding="utf-8")
            self.status = "APPLIED"
            return self.status
        except OSError as exc:
            self.status = "UNAVAILABLE_NO_ADMIN" if _is_permission_error(exc) else "ERROR"
            return self.status

    def verify_integrity(self, domains: Iterable[str]) -> bool:
        if not self.hosts_path.exists():
            return False
        content = self.hosts_path.read_text(encoding="utf-8", errors="replace")
        if MARKER_START not in content or MARKER_END not in content:
            return False
        for dom in domains:
            d = dom.strip().lower()
            if d and "*" not in d and f"127.0.0.1 {d}" not in content:
                return False
        return True

    def restore(self) -> str:
        res = self.remove()
        return str(res["status"])
