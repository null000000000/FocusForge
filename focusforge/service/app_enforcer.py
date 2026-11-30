"""Windows application allowlist enforcer with UWP and process-tree resolution."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
import logging
import os
import re
import shlex
from typing import Any, Callable, Iterable, Mapping, Sequence

import psutil

from focusforge.core.config import PROTECTED_PROCESS_NAMES
from focusforge.core.models import APP_ENFORCEMENT_MODES, AllowedApp, ValidationError

logger = logging.getLogger(__name__)

SW_MINIMIZE = 6
MAX_TREE_DEPTH = 64

_WNDENUMPROC = (
    ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    if os.name == "nt"
    else None
)


@dataclass(frozen=True)
class EnforcementAction:
    """Represents a legacy single-window enforcement decision."""

    pid: int
    exe_name: str
    hwnd: int
    action: str  # "MINIMIZED" | "FORCE_CLOSED" | "ALLOWED" | "PROTECTED"


@dataclass(frozen=True)
class _NormalizedAllowedApp:
    exe_name_lower: str
    exe_path_norm: str
    allow_children: bool


def _norm_path(path_value: str | None) -> str:
    cleaned = str(path_value or "").strip()
    if not cleaned:
        return ""
    return os.path.normcase(os.path.normpath(cleaned))


def _get_user32() -> ctypes.WinDLL:
    return ctypes.WinDLL("user32", use_last_error=True)


def _read_window_text(user32: ctypes.WinDLL, hwnd: int) -> str:
    try:
        length = int(user32.GetWindowTextLengthW(hwnd))
        if length <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(length + 1)
        copied = int(user32.GetWindowTextW(hwnd, buf, length + 1))
        return buf.value[:copied] if copied > 0 else ""
    except Exception:
        return ""


def _read_class_name(user32: ctypes.WinDLL, hwnd: int) -> str:
    try:
        buf = ctypes.create_unicode_buffer(256)
        copied = int(user32.GetClassNameW(hwnd, buf, 256))
        return buf.value[:copied] if copied > 0 else ""
    except Exception:
        return ""


def _default_window_enumerator() -> list[dict[str, Any]]:
    """Enumerate visible top-level windows defensively using Win32 ctypes."""
    if os.name != "nt" or _WNDENUMPROC is None:
        return []

    user32 = _get_user32()
    results: list[dict[str, Any]] = []

    def _callback(hwnd: int, _lparam: int) -> bool:
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            pid_val = int(pid.value)
            if pid_val <= 0:
                return True
            minimized = bool(user32.IsIconic(hwnd))
            title = _read_window_text(user32, hwnd)
            class_name = _read_class_name(user32, hwnd)
            results.append(
                {
                    "hwnd": int(hwnd),
                    "pid": pid_val,
                    "title": title,
                    "class_name": class_name,
                    "visible": True,
                    "minimized": minimized,
                }
            )
        except Exception:
            pass
        return True

    cb_ref = _WNDENUMPROC(_callback)
    try:
        ctypes.set_last_error(0)
        ok = user32.EnumWindows(cb_ref, 0)
        if not ok:
            err = ctypes.get_last_error()
            logger.debug("EnumWindows returned 0 (last_error=%s, collected=%d)", err, len(results))
    except OSError as exc:
        logger.debug("EnumWindows raised OSError (%s); returning %d collected", exc, len(results))
    return results


def _default_uwp_child_resolver(hwnd: int, host_pid: int) -> int:
    """Resolve the hosted CoreWindow child PID inside ApplicationFrameHost.exe."""
    if os.name != "nt" or _WNDENUMPROC is None or hwnd <= 0:
        return host_pid

    user32 = _get_user32()
    core_window_pids: list[int] = []
    other_child_pids: list[int] = []

    def _child_cb(child_hwnd: int, _lparam: int) -> bool:
        try:
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(child_hwnd, ctypes.byref(pid))
            child_pid = int(pid.value)
            if child_pid > 0 and child_pid != host_pid:
                cls_name = _read_class_name(user32, child_hwnd)
                if cls_name == "Windows.UI.Core.CoreWindow":
                    core_window_pids.append(child_pid)
                else:
                    other_child_pids.append(child_pid)
        except Exception:
            pass
        return True

    cb_ref = _WNDENUMPROC(_child_cb)
    try:
        user32.EnumChildWindows(hwnd, cb_ref, 0)
    except OSError:
        return host_pid

    if core_window_pids:
        return core_window_pids[0]
    if other_child_pids:
        return other_child_pids[0]
    return host_pid


def _default_minimize_window(hwnd: int) -> bool:
    if os.name != "nt" or hwnd <= 0:
        return False
    try:
        return bool(_get_user32().ShowWindow(hwnd, SW_MINIMIZE))
    except OSError:
        return False


def _default_kill_process(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        proc = psutil.Process(pid)
        proc.kill()
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, OSError):
        return False


_PYTHON_EXE_RE = re.compile(r"^pythonw?(?:\d+(?:\.\d+)*)?\.exe$")
_FOCUSFORGE_MODULES: frozenset[str] = frozenset(
    {"focusforge", "focusforge.ui", "focusforge.service"}
)
_FOCUSFORGE_SCRIPT_SUFFIXES: tuple[str, ...] = (
    "focusforge/ui/app.py",
    "focusforge/ui/__main__.py",
    "focusforge/service/daemon.py",
    "focusforge/service/__main__.py",
)
_FOCUSFORGE_SCRIPT_BASENAMES: frozenset[str] = frozenset(
    {"run_focusforge.py", "start_service.pyw"}
)


def _extract_cmdline(raw_cmdline: Any) -> list[str]:
    if isinstance(raw_cmdline, (list, tuple)):
        return [str(part) for part in raw_cmdline if part is not None]
    if isinstance(raw_cmdline, str) and raw_cmdline.strip():
        try:
            tokens = shlex.split(raw_cmdline, posix=False)
        except ValueError:
            tokens = raw_cmdline.split()
        cleaned: list[str] = []
        for tok in tokens:
            if len(tok) >= 2 and (
                (tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")
            ):
                tok = tok[1:-1]
            cleaned.append(tok)
        return cleaned
    return []


def _is_python_executable(exe_name: str) -> bool:
    norm = str(exe_name or "").strip().lower()
    return bool(_PYTHON_EXE_RE.match(norm))


def _is_focusforge_module(mod: str) -> bool:
    m = str(mod or "").strip().lower()
    if not m:
        return False
    return (
        m in _FOCUSFORGE_MODULES
        or m.startswith("focusforge.ui.")
        or m.startswith("focusforge.service.")
    )


def _is_focusforge_script_path(path_str: str) -> bool:
    cleaned = str(path_str or "").strip().replace("\\", "/").lower()
    if not cleaned:
        return False
    basename = cleaned.rsplit("/", 1)[-1]
    if basename in _FOCUSFORGE_SCRIPT_BASENAMES:
        return True
    for suffix in _FOCUSFORGE_SCRIPT_SUFFIXES:
        if cleaned == suffix or cleaned.endswith("/" + suffix):
            return True
    return False


def _is_focusforge_python_cmdline(cmdline: Sequence[str] | str | None) -> bool:
    """Return True iff Python cmdline launches FocusForge UI or service modules/entrypoints."""
    tokens = _extract_cmdline(cmdline)
    if not tokens:
        return False

    first_norm = tokens[0].strip().replace("\\", "/").lower()
    first_base = first_norm.rsplit("/", 1)[-1]
    if _is_python_executable(first_base) or first_base in {"python", "pythonw", "python3", "pythonw3"}:
        args = tokens[1:]
    else:
        args = tokens

    i = 0
    while i < len(args):
        tok = args[i].strip()
        if not tok:
            i += 1
            continue
        if tok == "-" or tok == "--":
            return False
        if tok == "-c" or tok.startswith("-c"):
            return False
        if tok == "-m":
            mod = args[i + 1] if i + 1 < len(args) else ""
            return _is_focusforge_module(mod)
        if tok.startswith("-m"):
            return _is_focusforge_module(tok[2:])
        if tok in {"-W", "-X", "--check-hash-based-pycs"}:
            i += 2
            continue
        if tok.startswith("-"):
            if len(tok) > 2 and not tok.startswith("--"):
                flags = tok[1:]
                if "c" in flags:
                    return False
                if flags.endswith("m"):
                    mod = args[i + 1] if i + 1 < len(args) else ""
                    return _is_focusforge_module(mod)
            i += 1
            continue
        return _is_focusforge_script_path(tok)

    return False


def _default_process_lookup(pid: int) -> dict[str, Any] | None:
    """Safely inspect a single process by PID via psutil."""
    if pid <= 0:
        return None
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            ppid_raw = proc.ppid()
            name = proc.name()
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe = ""
            try:
                cmdline = _extract_cmdline(proc.cmdline())
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                cmdline = []
            try:
                create_time = proc.create_time()
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                create_time = None
        return {
            "pid": int(pid),
            "ppid": int(ppid_raw) if ppid_raw is not None else 0,
            "name": str(name or ""),
            "exe": str(exe or ""),
            "cmdline": cmdline,
            "create_time": create_time,
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, TypeError, OSError):
        return None


def _build_psutil_snapshot() -> dict[int, dict[str, Any]]:
    """Collect a single non-crashing process snapshot via psutil.process_iter."""
    snapshot: dict[int, dict[str, Any]] = {}
    for proc in psutil.process_iter(
        attrs=["pid", "ppid", "name", "exe", "cmdline", "create_time"]
    ):
        try:
            info = proc.info
            pid = int(info["pid"])
            ppid_raw = info.get("ppid")
            ppid = int(ppid_raw) if ppid_raw is not None else 0
            snapshot[pid] = {
                "pid": pid,
                "ppid": ppid,
                "name": str(info.get("name") or ""),
                "exe": str(info.get("exe") or ""),
                "cmdline": _extract_cmdline(info.get("cmdline")),
                "create_time": info.get("create_time"),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, TypeError):
            continue
    return snapshot


def _normalize_rules(
    allowed_apps: Iterable[AllowedApp | Mapping[str, Any]],
) -> list[_NormalizedAllowedApp]:
    rules: list[_NormalizedAllowedApp] = []
    for item in allowed_apps:
        if isinstance(item, AllowedApp):
            exe_name = item.exe_name.strip().lower()
            exe_path = _norm_path(item.exe_path)
            allow_children = bool(item.allow_children)
        elif isinstance(item, Mapping):
            exe_name = str(item.get("exe_name") or "").strip().lower()
            exe_path = _norm_path(item.get("exe_path"))
            allow_children = bool(item.get("allow_children", True))
        else:
            continue
        if exe_name:
            rules.append(
                _NormalizedAllowedApp(
                    exe_name_lower=exe_name,
                    exe_path_norm=exe_path,
                    allow_children=allow_children,
                )
            )
    return rules


def _normalize_window_entry(win: Any) -> dict[str, Any] | None:
    if isinstance(win, Mapping):
        hwnd = int(win.get("hwnd", 0) or 0)
        pid = int(win.get("pid", 0) or 0)
        if pid <= 0:
            return None
        return {
            "hwnd": hwnd,
            "pid": pid,
            "title": str(win.get("title") or ""),
            "class_name": str(win.get("class_name") or ""),
            "visible": bool(win.get("visible", True)),
            "minimized": bool(win.get("minimized", False)),
            "child_pid": int(win["child_pid"]) if win.get("child_pid") is not None else None,
        }
    if isinstance(win, tuple) and len(win) >= 2:
        hwnd = int(win[0] or 0)
        pid = int(win[1] or 0)
        if pid <= 0:
            return None
        return {
            "hwnd": hwnd,
            "pid": pid,
            "title": "",
            "class_name": "",
            "visible": True,
            "minimized": False,
            "child_pid": None,
        }
    return None


def _normalize_proc_entry(pid: int, raw: Any) -> dict[str, Any] | None:
    if raw is None or isinstance(raw, BaseException):
        return None
    if isinstance(raw, type) and issubclass(raw, BaseException):
        return None
    if isinstance(raw, Mapping):
        return {
            "pid": int(raw.get("pid", pid)),
            "ppid": int(raw.get("ppid") or 0),
            "name": str(raw.get("name") or ""),
            "exe": str(raw.get("exe") or ""),
            "cmdline": _extract_cmdline(raw.get("cmdline")),
            "create_time": raw.get("create_time"),
        }
    if isinstance(raw, tuple) and len(raw) >= 2:
        return {
            "pid": int(pid),
            "ppid": int(raw[1] or 0),
            "name": str(raw[0] or ""),
            "exe": "",
            "cmdline": [],
            "create_time": None,
        }
    return None


class AppEnforcer:
    """Enforces application allowlist rules with UWP and process-tree inheritance."""

    def __init__(
        self,
        allowed_apps: Sequence[AllowedApp | Mapping[str, Any]] = (),
        app_enforcement_mode: str = "MINIMIZE",
        *,
        window_enumerator: Callable[[], list[Any]] | None = None,
        process_lookup: Callable[[int], Any] | None = None,
        process_map: Mapping[int, Any] | None = None,
        uwp_child_resolver: Callable[[int, int], int] | None = None,
        minimize_fn: Callable[[int], bool] | None = None,
        kill_fn: Callable[[int], bool] | None = None,
        self_pids: Iterable[int] | None = None,
        # Legacy prototype hooks preserved for backward compatibility
        enum_windows_fn: Callable[[], list[Any]] | None = None,
        process_snapshot_fn: Callable[[], Mapping[int, Any]] | None = None,
        own_pid: int | None = None,
    ) -> None:
        if app_enforcement_mode not in APP_ENFORCEMENT_MODES:
            raise ValidationError(
                f"Invalid app_enforcement_mode {app_enforcement_mode!r}; expected one of {APP_ENFORCEMENT_MODES}"
            )
        self.allowed_apps = list(allowed_apps)
        self.app_enforcement_mode = app_enforcement_mode

        self._legacy_list_return = (
            enum_windows_fn is not None
            or process_snapshot_fn is not None
            or own_pid is not None
        )

        self._window_enumerator = window_enumerator or enum_windows_fn or _default_window_enumerator
        self._process_lookup = process_lookup
        self._process_map = process_map
        self._process_snapshot_fn = process_snapshot_fn
        self._uwp_child_resolver = uwp_child_resolver or _default_uwp_child_resolver
        self._minimize_fn = minimize_fn or _default_minimize_window
        self._kill_fn = kill_fn or _default_kill_process

        pids: set[int] = {os.getpid()}
        if self_pids is not None:
            pids.update(int(p) for p in self_pids if p is not None)
        if own_pid is not None:
            pids.add(int(own_pid))
        self.self_pids: frozenset[int] = frozenset(pids)

    def enumerate_visible_windows(self) -> list[dict[str, Any]]:
        """Return normalized list of visible top-level window dicts."""
        raw_windows = self._window_enumerator()
        normalized: list[dict[str, Any]] = []
        for entry in raw_windows:
            norm = _normalize_window_entry(entry)
            if norm is not None and norm["visible"]:
                normalized.append(norm)
        return normalized

    @staticmethod
    def is_protected_process(
        exe_name: str,
        pid: int,
        self_pids: Iterable[int] | int,
        cmdline: Sequence[str] | str | None = None,
    ) -> bool:
        """Return True if a process must never be FORCE_CLOSEd (or MINIMIZEd for FocusForge)."""
        pid_set = {self_pids} if isinstance(self_pids, int) else set(self_pids)
        if pid in pid_set or pid <= 4:
            return True
        norm = str(exe_name or "").strip().lower()
        if not norm:
            return True
        if norm in PROTECTED_PROCESS_NAMES:
            return True
        if norm.startswith("focusforge") or norm == "msedgewebview2.exe":
            return True
        if _is_python_executable(norm) and _is_focusforge_python_cmdline(cmdline):
            return True
        return False

    @staticmethod
    def _matches_rule(proc_info: Mapping[str, Any], rule: _NormalizedAllowedApp) -> bool:
        proc_name = str(proc_info.get("name") or "").strip().lower()
        if proc_name != rule.exe_name_lower:
            return False
        if rule.exe_path_norm:
            return _norm_path(proc_info.get("exe")) == rule.exe_path_norm
        return True

    def _is_pid_allowed(
        self,
        pid: int,
        lookup_fn: Callable[[int], dict[str, Any] | None],
        rules: Sequence[_NormalizedAllowedApp],
    ) -> bool:
        current_pid = pid
        visited: set[int] = set()
        depth = 0

        while depth < MAX_TREE_DEPTH:
            if current_pid <= 0 or current_pid in visited:
                break
            visited.add(current_pid)
            proc_info = lookup_fn(current_pid)
            if proc_info is None:
                break

            for rule in rules:
                if depth > 0 and not rule.allow_children:
                    continue
                if self._matches_rule(proc_info, rule):
                    return True

            ppid = int(proc_info.get("ppid") or 0)
            if ppid <= 0 or ppid == current_pid or ppid in visited:
                break
            parent_info = lookup_fn(ppid)
            if parent_info is None:
                break

            child_ct = proc_info.get("create_time")
            parent_ct = parent_info.get("create_time")
            if child_ct is not None and parent_ct is not None:
                try:
                    if float(parent_ct) > float(child_ct):
                        break
                except (TypeError, ValueError):
                    pass

            current_pid = ppid
            depth += 1

        return False

    def enforce_once(
        self,
        allowed_apps: Sequence[AllowedApp | Mapping[str, Any]] | None = None,
        app_enforcement_mode: str | None = None,
        *,
        mode: str | None = None,
        windows: Sequence[Any] | None = None,
        process_lookup: Callable[[int], Any] | None = None,
        process_map: Mapping[int, Any] | None = None,
        uwp_child_resolver: Callable[[int, int], int] | None = None,
        minimize_fn: Callable[[int], bool] | None = None,
        kill_fn: Callable[[int], bool] | None = None,
    ) -> dict[str, Any] | list[EnforcementAction]:
        """Evaluate visible windows once and apply MINIMIZE or FORCE_CLOSE to non-allowed apps."""
        effective_mode = mode or app_enforcement_mode or self.app_enforcement_mode
        if effective_mode not in APP_ENFORCEMENT_MODES:
            raise ValidationError(
                f"Invalid app_enforcement_mode {effective_mode!r}; expected one of {APP_ENFORCEMENT_MODES}"
            )

        rules = _normalize_rules(
            self.allowed_apps if allowed_apps is None else allowed_apps
        )

        active_lookup_fn = process_lookup or self._process_lookup
        active_proc_map = process_map if process_map is not None else self._process_map
        active_uwp_resolver = uwp_child_resolver or self._uwp_child_resolver
        active_minimize = minimize_fn or self._minimize_fn
        active_kill = kill_fn or self._kill_fn

        snapshot_cache: dict[int, dict[str, Any]] | None = None
        if active_lookup_fn is None and active_proc_map is None:
            if self._process_snapshot_fn is not None:
                raw_snap = self._process_snapshot_fn()
                snapshot_cache = {}
                for k, v in raw_snap.items():
                    norm = _normalize_proc_entry(int(k), v)
                    if norm is not None:
                        snapshot_cache[int(k)] = norm
            else:
                snapshot_cache = _build_psutil_snapshot()

        def _lookup(pid: int) -> dict[str, Any] | None:
            if active_lookup_fn is not None:
                try:
                    raw = active_lookup_fn(pid)
                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    LookupError,
                    OSError,
                ):
                    return None
                return _normalize_proc_entry(pid, raw)
            if active_proc_map is not None:
                return _normalize_proc_entry(pid, active_proc_map.get(pid))
            assert snapshot_cache is not None
            return snapshot_cache.get(pid)

        if windows is not None:
            win_list = []
            for entry in windows:
                norm = _normalize_window_entry(entry)
                if norm is not None and norm["visible"]:
                    win_list.append(norm)
        else:
            win_list = self.enumerate_visible_windows()

        summary: dict[str, Any] = {
            "minimized": [],
            "killed": [],
            "allowed": [],
            "protected": [],
            "errors": [],
        }
        legacy_actions: list[EnforcementAction] = []
        handled_kill_pids: set[int] = set()
        handled_min_hwnds: set[int] = set()

        for win in win_list:
            hwnd = int(win["hwnd"])
            host_pid = int(win["pid"])
            host_proc = _lookup(host_pid)
            host_name = str(host_proc.get("name") or "").strip().lower() if host_proc else ""

            target_pid = host_pid
            is_uwp_host = (
                host_name == "applicationframehost.exe"
                or win.get("class_name") == "ApplicationFrameWindow"
            )
            if is_uwp_host:
                resolved = host_pid
                if active_uwp_resolver is not None:
                    try:
                        resolved = int(active_uwp_resolver(hwnd, host_pid))
                    except Exception:
                        resolved = host_pid
                if resolved == host_pid and win.get("child_pid") is not None:
                    resolved = int(win["child_pid"])
                if resolved > 0:
                    target_pid = resolved

            target_proc = host_proc if target_pid == host_pid else _lookup(target_pid)
            target_name = (
                str(target_proc.get("name") or "").strip().lower()
                if target_proc is not None
                else ""
            )

            # Unresolved process (e.g., AccessDenied/NoSuchProcess): auto-protect from blind kill/minimize
            if target_proc is None:
                summary["protected"].append(target_pid)
                continue

            if self._is_pid_allowed(target_pid, _lookup, rules):
                summary["allowed"].append(target_pid)
                legacy_actions.append(EnforcementAction(target_pid, target_name, hwnd, "ALLOWED"))
                continue

            is_self = (target_pid in self.self_pids) or target_name.startswith("focusforge")
            is_protected = is_self or self.is_protected_process(
                target_name, target_pid, self.self_pids, target_proc.get("cmdline")
            )
            if is_protected:
                summary["protected"].append(target_pid)
                legacy_actions.append(EnforcementAction(target_pid, target_name, hwnd, "PROTECTED"))
                continue

            if effective_mode == "FORCE_CLOSE":
                if target_pid in handled_kill_pids:
                    continue
                handled_kill_pids.add(target_pid)
                try:
                    ok = bool(active_kill(target_pid))
                    if ok:
                        summary["killed"].append(target_pid)
                        legacy_actions.append(
                            EnforcementAction(target_pid, target_name, hwnd, "FORCE_CLOSED")
                        )
                    else:
                        summary["errors"].append(f"kill returned False for pid={target_pid}")
                except Exception as exc:
                    summary["errors"].append(f"kill failed for pid={target_pid}: {exc}")
            else:
                if win.get("minimized", False) or hwnd in handled_min_hwnds:
                    continue
                handled_min_hwnds.add(hwnd)
                try:
                    ok = bool(active_minimize(hwnd))
                    if ok:
                        summary["minimized"].append(hwnd)
                        legacy_actions.append(
                            EnforcementAction(target_pid, target_name, hwnd, "MINIMIZED")
                        )
                    else:
                        summary["errors"].append(f"minimize returned False for hwnd={hwnd}")
                except Exception as exc:
                    summary["errors"].append(f"minimize failed for hwnd={hwnd}: {exc}")

        if self._legacy_list_return:
            return legacy_actions
        return summary
