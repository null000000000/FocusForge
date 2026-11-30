"""Shared fixtures, safety guards, and opaque-box contract adapters for FocusForge E2E tests.

CRITICAL IMPORT-SAFETY RULE:
This module and all test_*.py modules in tests/e2e/ MUST contain ZERO top-level
`import focusforge` statements so `pytest --collect-only` succeeds even before
implementation modules are completed. All `focusforge.*` imports happen lazily via
`require_module()` inside tests or fixtures, and missing modules fail loudly with
`ModuleNotFoundError` (never `pytest.skip`).
"""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import os
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

E2E_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = E2E_DIR.parents[1]
SYSTEM_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
LIVE_API_PORT = 48921
LIVE_PIPE_NAME = r"\\.\pipe\FocusForgeIPC"
_INITIAL_LOCALAPPDATA = os.environ.get("LOCALAPPDATA", "")
_ACTIVE_ENV: IsolatedEnv | None = None


def pytest_configure(config: pytest.Config) -> None:
    """Register tier markers and ensure PROJECT_ROOT is on sys.path."""
    root_str = str(PROJECT_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    config.addinivalue_line("markers", "tier1: Tier 1 feature coverage E2E tests")
    config.addinivalue_line("markers", "tier2: Tier 2 boundary & corner-case E2E tests")
    config.addinivalue_line("markers", "tier3: Tier 3 pairwise combination E2E tests")
    config.addinivalue_line("markers", "tier4: Tier 4 real-world scenario E2E tests")


def require_module(dotted_path: str) -> Any:
    """Lazily import a FocusForge module; fail loudly on ModuleNotFoundError."""
    root_str = str(PROJECT_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    return importlib.import_module(dotted_path)


def _sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _pipe_exists(pipe_name: str) -> bool:
    try:
        import win32file  # type: ignore[import-untyped]
        import pywintypes  # type: ignore[import-untyped]

        try:
            handle = win32file.CreateFile(
                pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            win32file.CloseHandle(handle)
            return True
        except pywintypes.error as exc:
            # ERROR_PIPE_BUSY (231) means the pipe exists; ERROR_FILE_NOT_FOUND (2) means absent.
            return exc.winerror == 231
    except ImportError:
        return False


def _snapshot_dir(path: Path) -> dict[str, tuple[int, str | None]] | None:
    if not path.exists():
        return None
    snap: dict[str, tuple[int, str | None]] = {}
    for item in sorted(path.rglob("*")):
        rel = str(item.relative_to(path))
        if item.is_file():
            snap[rel] = (item.stat().st_size, _sha256_file(item))
        else:
            snap[rel] = (-1, None)
    return snap


def alloc_free_port() -> int:
    """Allocate an ephemeral free TCP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def unique_pipe_name() -> str:
    """Generate a unique Windows Named Pipe path for isolated E2E runs."""
    return rf"\\.\pipe\FocusForgeIPC_test_{uuid.uuid4().hex[:12]}"


@pytest.fixture(scope="session", autouse=True)
def system_safety_guard() -> Iterator[None]:
    """Ensure E2E tests never mutate live system hosts, live DB, port 48921, or live IPC pipe."""
    hosts_before = _sha256_file(SYSTEM_HOSTS_PATH)
    live_data_dir = (
        Path(_INITIAL_LOCALAPPDATA) / "FocusForge"
        if _INITIAL_LOCALAPPDATA
        else Path.home() / "AppData" / "Local" / "FocusForge"
    )
    live_dir_before = _snapshot_dir(live_data_dir)
    port_before = _is_tcp_port_open("127.0.0.1", LIVE_API_PORT)
    pipe_before = _pipe_exists(LIVE_PIPE_NAME)

    yield

    hosts_after = _sha256_file(SYSTEM_HOSTS_PATH)
    assert hosts_after == hosts_before, (
        f"SAFETY VIOLATION: {SYSTEM_HOSTS_PATH} was modified during E2E tests!"
    )

    live_dir_after = _snapshot_dir(live_data_dir)
    assert live_dir_after == live_dir_before, (
        f"SAFETY VIOLATION: Live user data directory {live_data_dir} was mutated during E2E tests!"
    )

    if not port_before:
        assert not _is_tcp_port_open("127.0.0.1", LIVE_API_PORT), (
            f"SAFETY VIOLATION: Live TCP port 127.0.0.1:{LIVE_API_PORT} was opened during E2E tests!"
        )

    if not pipe_before:
        assert not _pipe_exists(LIVE_PIPE_NAME), (
            f"SAFETY VIOLATION: Live Named Pipe {LIVE_PIPE_NAME} was created during E2E tests!"
        )


@dataclass
class IsolatedEnv:
    tmp_path: Path
    localappdata: Path
    data_dir: Path
    db_path: Path
    hosts_path: Path
    port: int
    pipe_name: str
    _conns: list[sqlite3.Connection] = field(default_factory=list)

    def track_conn(self, conn: sqlite3.Connection) -> sqlite3.Connection:
        self._conns.append(conn)
        return conn

    def close_tracked(self) -> None:
        while self._conns:
            conn = self._conns.pop()
            try:
                conn.close()
            except Exception:
                pass

    def env_dict(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env["LOCALAPPDATA"] = str(self.localappdata)
        env["FOCUSFORGE_DATA_DIR"] = str(self.data_dir)
        env["FOCUSFORGE_DB_PATH"] = str(self.db_path)
        env["FOCUSFORGE_HOSTS_PATH"] = str(self.hosts_path)
        env["FOCUSFORGE_API_PORT"] = str(self.port)
        env["FOCUSFORGE_PIPE_NAME"] = self.pipe_name
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{PROJECT_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(PROJECT_ROOT)
        )
        if extra:
            env.update(extra)
        return env


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[IsolatedEnv]:
    """Provide isolated SQLite DB, temp hosts file, LOCALAPPDATA, ephemeral port, and unique pipe."""
    localappdata = tmp_path / "localappdata"
    data_dir = localappdata / "FocusForge"
    data_dir.mkdir(parents=True, exist_ok=True)

    db_path = tmp_path / "focusforge.db"
    hosts_path = tmp_path / "hosts"
    hosts_path.write_text("127.0.0.1 localhost\n::1 localhost\n", encoding="utf-8")

    port = alloc_free_port()
    pipe_name = unique_pipe_name()

    monkeypatch.setenv("LOCALAPPDATA", str(localappdata))
    monkeypatch.setenv("FOCUSFORGE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("FOCUSFORGE_DB_PATH", str(db_path))
    monkeypatch.setenv("FOCUSFORGE_HOSTS_PATH", str(hosts_path))
    monkeypatch.setenv("FOCUSFORGE_API_PORT", str(port))
    monkeypatch.setenv("FOCUSFORGE_PIPE_NAME", pipe_name)

    env_obj = IsolatedEnv(
        tmp_path=tmp_path,
        localappdata=localappdata,
        data_dir=data_dir,
        db_path=db_path,
        hosts_path=hosts_path,
        port=port,
        pipe_name=pipe_name,
    )
    global _ACTIVE_ENV
    prev_env = _ACTIVE_ENV
    _ACTIVE_ENV = env_obj
    try:
        yield env_obj
    finally:
        _ACTIVE_ENV = prev_env
        env_obj.close_tracked()
        for p in tmp_path.rglob("*"):
            if p.is_file():
                try:
                    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass


class ManagedProcessList:
    """Tracks spawned child processes and guarantees termination/kill on teardown."""

    def __init__(self) -> None:
        self._procs: list[subprocess.Popen[Any]] = []

    def track(self, proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
        self._procs.append(proc)
        return proc

    def spawn_tk_window(self, title: str = "FocusForgeTestTarget") -> subprocess.Popen[str]:
        script = (
            "import tkinter as tk\n"
            "root = tk.Tk()\n"
            f"root.title({title!r})\n"
            "root.geometry('240x120+40+40')\n"
            "root.update()\n"
            "print('READY', flush=True)\n"
            "root.after(20000, root.destroy)\n"
            "root.mainloop()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.track(proc)
        if proc.stdout is not None:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if "READY" in line:
                    break
                if proc.poll() is not None:
                    break
        return proc

    def cleanup(self) -> None:
        while self._procs:
            proc = self._procs.pop()
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass


@pytest.fixture
def managed_processes() -> Iterator[ManagedProcessList]:
    mgr = ManagedProcessList()
    try:
        yield mgr
    finally:
        mgr.cleanup()


@pytest.fixture
def readonly_hosts_factory() -> Iterator[Callable[[Path], Any]]:
    """Context-manager factory making a temp hosts file read-only on Windows via stat.S_IREAD."""
    restorers: list[Path] = []

    @contextmanager
    def _make_readonly(path: Path) -> Iterator[Path]:
        restorers.append(path)
        os.chmod(path, stat.S_IREAD)
        try:
            yield path
        finally:
            if path.exists():
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)

    try:
        yield _make_readonly
    finally:
        for p in restorers:
            if p.exists():
                try:
                    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Flexible Opaque-Box Contract Adapters (inspect.signature-driven)
# ---------------------------------------------------------------------------


def call_with_signature(fn: Callable[..., Any], /, **candidates: Any) -> Any:
    """Invoke a callable by matching parameter names against its inspect.signature."""
    sig = inspect.signature(fn)
    params = sig.parameters
    accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

    aliases: dict[str, tuple[str, ...]] = {
        "db_path": ("db_path", "path", "database_path", "db_file"),
        "hosts_path": ("hosts_path", "path", "target_path", "file_path"),
        "backup_path": ("backup_path", "bak_path"),
        "backup_dir": ("backup_dir", "data_dir"),
        "data_dir": ("data_dir", "backup_dir", "app_data_dir"),
        "port": ("port", "api_port"),
        "host": ("host", "bind_host"),
        "pipe_name": ("pipe_name", "name", "pipe_path"),
        "conn": ("conn", "connection"),
        "db": ("db", "database"),
        "web_rules": ("web_rules", "rules"),
        "web_whitelist_only": ("web_whitelist_only", "whitelist_only"),
        "session_active": ("session_active", "is_active"),
        "app_enforcement_mode": ("app_enforcement_mode", "enforcement_mode", "mode"),
    }

    kwargs: dict[str, Any] = {}
    used_params: set[str] = set()

    for key, val in candidates.items():
        if val is None and key not in params:
            continue
        if key in params:
            kwargs[key] = val
            used_params.add(key)
            continue
        for alt in aliases.get(key, ()):
            if alt in params and alt not in used_params:
                kwargs[alt] = val
                used_params.add(alt)
                break
        else:
            if accepts_kwargs:
                kwargs[key] = val

    return fn(**kwargs)


def open_sqlite_conn(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db_adapter(db_path: Path) -> Any:
    """Initialize SQLite DB using focusforge.core.database's public entrypoint."""
    mod = require_module("focusforge.core.database")
    for fn_name in ("init_db", "initialize_database", "init_database"):
        fn = getattr(mod, fn_name, None)
        if callable(fn):
            res = call_with_signature(fn, db_path=db_path)
            if isinstance(res, sqlite3.Connection):
                res.close()
            return res

    db_cls = getattr(mod, "Database", None)
    if db_cls is not None:
        inst = call_with_signature(db_cls, db_path=db_path)
        for m_name in ("init", "initialize", "init_db", "ensure_initialized"):
            m = getattr(inst, m_name, None)
            if callable(m):
                m()
                break
        close_m = getattr(inst, "close", None)
        if callable(close_m):
            close_m()
        return inst

    raise AssertionError("focusforge.core.database lacks init_db/Database contract")


def _construct_repo(cls: type[Any], db_path: Path, conn: sqlite3.Connection | None) -> Any:
    sig = inspect.signature(cls)
    params = list(sig.parameters.keys())
    if "conn" in params or "connection" in params:
        if conn is None:
            conn = open_sqlite_conn(db_path)
            if _ACTIVE_ENV is not None:
                _ACTIVE_ENV.track_conn(conn)
        return call_with_signature(cls, conn=conn, db_path=db_path)
    if "db_path" in params or "path" in params or "database_path" in params:
        return call_with_signature(cls, db_path=db_path)
    if "db" in params or "database" in params:
        db_mod = require_module("focusforge.core.database")
        db_cls = getattr(db_mod, "Database", None)
        if db_cls is not None:
            return call_with_signature(cls, db=call_with_signature(db_cls, db_path=db_path))
    if conn is not None:
        try:
            return cls(conn)
        except TypeError:
            pass
    return cls(db_path)


def get_repos_adapter(db_path: Path, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
    """Return dictionary of initialized repository instances."""
    mod = require_module("focusforge.core.repositories")
    return {
        "profile": _construct_repo(getattr(mod, "ProfileRepository"), db_path, conn),
        "apps": _construct_repo(getattr(mod, "AllowedAppRepository"), db_path, conn),
        "rules": _construct_repo(getattr(mod, "WebRuleRepository"), db_path, conn),
        "sessions": _construct_repo(getattr(mod, "SessionRepository"), db_path, conn),
    }


def _extract_attr_or_key(obj: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(obj, dict) and name in obj:
            return obj[name]
        if hasattr(obj, name):
            return getattr(obj, name)
    return default


def evaluate_url_adapter(
    url: str,
    web_rules: list[Any],
    *,
    web_whitelist_only: bool = True,
    session_active: bool = True,
) -> dict[str, Any]:
    """Evaluate a URL through focusforge.core.web_matcher and normalize verdict dict."""
    mod = require_module("focusforge.core.web_matcher")
    fn = None
    for name in ("evaluate_url", "match_url", "check_url", "is_url_allowed"):
        cand = getattr(mod, name, None)
        if callable(cand):
            fn = cand
            break
    if fn is None:
        cls = getattr(mod, "WebMatcher", None)
        if cls is not None:
            inst = cls()
            for name in ("evaluate_url", "evaluate", "match_url", "match"):
                cand = getattr(inst, name, None)
                if callable(cand):
                    fn = cand
                    break
    if fn is None:
        raise AssertionError("focusforge.core.web_matcher has no evaluate_url/WebMatcher contract")

    sig = inspect.signature(fn)
    if "policy" in sig.parameters:
        models = require_module("focusforge.core.models")
        snap = models.PolicySnapshot(
            schema_version=1,
            generated_at_utc=models.format_utc(models.utc_now()),
            session_active=session_active,
            session_id=1 if session_active else None,
            session_end_time_utc=models.format_utc(models.utc_now()) if session_active else None,
            remaining_seconds=600 if session_active else 0,
            lock_type="NONE",
            profile_id=1,
            profile_name="Default Deep Work",
            app_enforcement_mode="MINIMIZE",
            web_whitelist_only=web_whitelist_only,
            web_rules=[
                r.to_policy_dict() if hasattr(r, "to_policy_dict") else r for r in web_rules
            ],
        )
        res = fn(url=url, policy=snap)
    else:
        res = call_with_signature(
            fn,
            url=url,
            web_rules=web_rules,
            web_whitelist_only=web_whitelist_only,
            session_active=session_active,
        )

    if isinstance(res, bool):
        return {"allowed": res, "reason": "", "matched_rule": None}
    return {
        "allowed": bool(_extract_attr_or_key(res, "allowed", "is_allowed")),
        "reason": str(_extract_attr_or_key(res, "reason", default="")),
        "matched_rule": _extract_attr_or_key(res, "matched_rule", "rule", default=None),
    }


def lock_manager_adapter() -> Any:
    """Return focusforge.core.lock_manager module or LockManager instance."""
    return require_module("focusforge.core.lock_manager")


def create_hosts_enforcer(hosts_path: Path, backup_dir: Path | None = None) -> Any:
    """Instantiate HostsEnforcer pointing strictly at isolated temp hosts_path."""
    mod = require_module("focusforge.service.hosts_enforcer")
    cls = getattr(mod, "HostsEnforcer")
    bdir = backup_dir or hosts_path.parent
    return call_with_signature(
        cls,
        hosts_path=hosts_path,
        backup_path=bdir / "hosts.focusforge.bak",
        backup_dir=bdir,
        data_dir=bdir,
    )


def create_app_enforcer(**kwargs: Any) -> Any:
    mod = require_module("focusforge.service.app_enforcer")
    cls = getattr(mod, "AppEnforcer")
    return call_with_signature(cls, **kwargs)


def http_request_json(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | str | None = None,
    timeout: float = 3.0,
) -> tuple[int, dict[str, str], Any]:
    """Send an HTTP request to 127.0.0.1:<port> and return (status, headers, json_or_text)."""
    url = f"http://127.0.0.1:{port}{path}"
    data: bytes | None = None
    headers: dict[str, str] = {}
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = raw
            return resp.status, resp_headers, parsed
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in err.headers.items()}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = raw
        return err.code, resp_headers, parsed


def send_ipc_command(pipe_name: str, payload: dict[str, Any] | str, timeout: float = 3.0) -> dict[str, Any]:
    """Send a JSON command over a Windows Named Pipe (prefers project client, falls back to raw pipe)."""
    ipc_mod = require_module("focusforge.service.ipc")
    if isinstance(payload, dict):
        for fn_name in ("send_ipc_command", "send_command", "ipc_request"):
            fn = getattr(ipc_mod, fn_name, None)
            if callable(fn):
                return call_with_signature(fn, pipe_name=pipe_name, payload=payload, request=payload, timeout=timeout)
        client_cls = getattr(ipc_mod, "IpcClient", None) or getattr(ipc_mod, "NamedPipeClient", None)
        if client_cls is not None:
            client = call_with_signature(client_cls, pipe_name=pipe_name, timeout=timeout)
            for m_name in ("send", "request", "call", "send_command"):
                m = getattr(client, m_name, None)
                if callable(m):
                    return m(payload)

    # Raw Win32 Named Pipe fallback (works for malformed JSON tests too)
    import win32file  # type: ignore[import-untyped]
    import pywintypes  # type: ignore[import-untyped]

    raw_str = payload if isinstance(payload, str) else json.dumps(payload)
    if not raw_str.endswith("\n"):
        raw_str += "\n"

    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            handle = win32file.CreateFile(
                pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            try:
                win32file.WriteFile(handle, raw_str.encode("utf-8"))
                chunks: list[bytes] = []
                while True:
                    try:
                        _, data = win32file.ReadFile(handle, 65536)
                        if not data:
                            break
                        chunks.append(data)
                        if b"\n" in data:
                            break
                    except pywintypes.error as read_err:
                        if read_err.winerror in (109, 232, 233):  # ERROR_BROKEN_PIPE / NO_DATA
                            break
                        raise
                text = b"".join(chunks).decode("utf-8", errors="replace").strip()
                first_line = text.splitlines()[0] if text else "{}"
                return json.loads(first_line)
            finally:
                win32file.CloseHandle(handle)
        except pywintypes.error as exc:
            last_err = exc
            time.sleep(0.05)

    raise TimeoutError(f"Could not connect to Named Pipe {pipe_name}: {last_err}")


def spawn_isolated_daemon(
    env_obj: IsolatedEnv,
    managed_procs: ManagedProcessList,
    *,
    extra_env: dict[str, str] | None = None,
    poll_interval_ms: int = 200,
    heartbeat_timeout_s: float | None = None,
    timeout: float = 10.0,
) -> subprocess.Popen[str]:
    """Launch focusforge.service.daemon in an isolated subprocess and wait for HTTP /status."""
    require_module("focusforge.service.daemon")
    merged_extra = {
        "FOCUSFORGE_POLL_INTERVAL_MS": str(poll_interval_ms),
    }
    if heartbeat_timeout_s is not None:
        merged_extra["FOCUSFORGE_HEARTBEAT_TIMEOUT_SECONDS"] = str(heartbeat_timeout_s)
    if extra_env:
        merged_extra.update(extra_env)

    cmd = [
        sys.executable,
        "-m",
        "focusforge.service.daemon",
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        env=env_obj.env_dict(merged_extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    managed_procs.track(proc)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2.0)
            raise RuntimeError(
                f"Isolated daemon exited prematurely (code={proc.returncode}):\nSTDOUT:\n{out}\nSTDERR:\n{err}"
            )
        try:
            code, _, data = http_request_json(env_obj.port, "GET", "/status", timeout=0.5)
            if code == 200 and isinstance(data, dict) and data.get("service_running"):
                return proc
        except Exception:
            time.sleep(0.1)

    raise TimeoutError(f"Daemon did not become ready on 127.0.0.1:{env_obj.port} within {timeout}s")


def run_node_matcher_batch(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evaluate a batch of {url, policy} cases against extension/matcher.js via Node.js."""
    matcher_path = PROJECT_ROOT / "extension" / "matcher.js"
    assert matcher_path.exists(), f"Missing extension matcher: {matcher_path}"

    runner_js = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const { pathToFileURL } = require('node:url');

async function loadMatcher(filePath) {
  try {
    const mod = await import(pathToFileURL(filePath).href);
    if (mod && typeof mod.evaluateUrl === 'function') return mod;
    if (mod && mod.default && typeof mod.default.evaluateUrl === 'function') return mod.default;
    if (mod && (mod.matchUrl || mod.evaluatePolicy || mod.checkUrl)) return mod;
  } catch (_) {}
  try {
    const req = require(filePath);
    if (req && typeof req === 'object') return req;
  } catch (_) {}
  const src = fs.readFileSync(filePath, 'utf8');
  const sandbox = {
    module: { exports: {} },
    exports: {},
    URL,
    URLSearchParams,
    console,
    self: {},
    globalThis: {},
  };
  vm.runInNewContext(src, sandbox, { filename: filePath });
  return Object.assign({}, sandbox, sandbox.self, sandbox.globalThis, sandbox.module.exports);
}

(async () => {
  const matcherPath = process.argv[1];
  const cases = JSON.parse(process.argv[2]);
  const m = await loadMatcher(matcherPath);
  const fn = m.evaluateUrl || m.matchUrl || m.evaluatePolicy || m.checkUrl || m.isUrlAllowed;
  if (typeof fn !== 'function') {
    console.error('No matcher export found in matcher.js. Keys:', Object.keys(m));
    process.exit(2);
  }
  const results = cases.map((c) => {
    const res = fn(c.url, c.policy);
    if (typeof res === 'boolean') return { allowed: res, reason: '' };
    return {
      allowed: Boolean(res && (res.allowed !== undefined ? res.allowed : res.isAllowed)),
      reason: String((res && res.reason) || ''),
    };
  });
  process.stdout.write(JSON.stringify(results));
})();
"""
    proc = subprocess.run(
        ["node", "-e", runner_js, str(matcher_path), json.dumps(cases)],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"Node matcher failed ({proc.returncode}): {proc.stderr}"
    return json.loads(proc.stdout)


def run_node_script(js_code: str, args: list[str] | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    """Run an inline Node.js script with shell=False and assertable stdout/stderr."""
    cmd = ["node", "-e", js_code]
    if args:
        cmd.extend(args)
    return subprocess.run(
        cmd,
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
        timeout=timeout,
    )


def parse_ps1_ast(ps1_path: Path) -> dict[str, Any]:
    """Parse a PowerShell script with [System.Management.Automation.Language.Parser]::ParseFile."""
    assert ps1_path.exists(), f"Missing PowerShell script: {ps1_path}"
    ps_cmd = (
        "$tokens = $null; $errors = $null; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{str(ps1_path).replace(chr(39), chr(39)*2)}', [ref]$tokens, [ref]$errors); "
        "$errList = @($errors | ForEach-Object { $_.Message }); "
        "$params = @(); "
        "if ($ast.ParamBlock) { $params = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }; "
        "@{ errorCount = $errList.Count; errors = $errList; params = $params } | ConvertTo-Json -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"PowerShell AST invocation failed: {proc.stderr}"
    return json.loads(proc.stdout.strip())


# ---------------------------------------------------------------------------
# Resilient Repository / Lock / Server / Service Contract Helpers
# ---------------------------------------------------------------------------


def call_first_method(obj: Any, names: tuple[str, ...], /, *args: Any, **kwargs: Any) -> Any:
    """Invoke the first matching callable method on obj, adapting kwargs via inspect.signature."""
    for name in names:
        fn = getattr(obj, name, None)
        if callable(fn):
            if args:
                return fn(*args, **kwargs)
            return call_with_signature(fn, **kwargs)
    raise AttributeError(f"{type(obj).__name__} lacks any of methods {names!r}")


def repo_get_default_profile(profile_repo: Any) -> Any:
    for name in ("get_default", "get_default_profile", "get_active_profile"):
        fn = getattr(profile_repo, name, None)
        if callable(fn):
            return fn()
    for name in ("get_by_id", "get"):
        fn = getattr(profile_repo, name, None)
        if callable(fn):
            return fn(1)
    raise AttributeError("ProfileRepository lacks get_default / get_by_id")


def repo_update_profile(profile_repo: Any, profile_id: int, **kwargs: Any) -> Any:
    for name in ("update", "update_profile"):
        fn = getattr(profile_repo, name, None)
        if callable(fn):
            return call_with_signature(fn, profile_id=profile_id, id=profile_id, **kwargs)
    raise AttributeError("ProfileRepository lacks update / update_profile")


def repo_list_allowed_apps(apps_repo: Any, profile_id: int = 1) -> list[Any]:
    return list(call_first_method(apps_repo, ("list_for_profile", "list_by_profile", "list", "get_all"), profile_id=profile_id))


def repo_add_allowed_app(
    apps_repo: Any,
    profile_id: int,
    display_name: str,
    exe_name: str,
    exe_path: str = "",
    allow_children: bool = True,
) -> Any:
    return call_first_method(
        apps_repo,
        ("add", "create", "add_app"),
        profile_id=profile_id,
        display_name=display_name,
        exe_name=exe_name,
        exe_path=exe_path,
        allow_children=allow_children,
    )


def repo_remove_allowed_app(apps_repo: Any, app_id: int) -> Any:
    for name in ("remove", "delete", "remove_app"):
        fn = getattr(apps_repo, name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            if "app_id" in sig.parameters:
                return fn(app_id=app_id)
            if "id" in sig.parameters:
                return fn(id=app_id)
            return fn(app_id)
    raise AttributeError("AllowedAppRepository lacks remove / delete")


def repo_list_web_rules(rules_repo: Any, profile_id: int = 1) -> list[Any]:
    return list(call_first_method(rules_repo, ("list_for_profile", "list_by_profile", "list", "get_all"), profile_id=profile_id))


def repo_add_web_rule(rules_repo: Any, profile_id: int, pattern: str, rule_type: str) -> Any:
    return call_first_method(
        rules_repo,
        ("add", "create", "add_rule"),
        profile_id=profile_id,
        pattern=pattern,
        rule_type=rule_type,
    )


def repo_remove_web_rule(rules_repo: Any, rule_id: int) -> Any:
    for name in ("remove", "delete", "remove_rule"):
        fn = getattr(rules_repo, name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            if "rule_id" in sig.parameters:
                return fn(rule_id=rule_id)
            if "id" in sig.parameters:
                return fn(id=rule_id)
            return fn(rule_id)
    raise AttributeError("WebRuleRepository lacks remove / delete")


def _unwrap_session_result(res: Any) -> Any:
    if isinstance(res, tuple) and len(res) == 2:
        return res[0]
    return res


def _insert_session_row_directly(
    session_repo: Any,
    profile_id: int,
    start_time: str,
    end_time: str,
    lock_type: str,
    lock_secret_hash: str,
    status: str,
) -> Any:
    models = require_module("focusforge.core.models")
    db_obj = getattr(session_repo, "db", None)
    if db_obj is not None and callable(getattr(db_obj, "connection", None)):
        with db_obj.connection() as conn:
            cur = conn.execute(
                "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, lock_secret_hash, status) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                (int(profile_id), start_time, end_time, lock_type, lock_secret_hash, status),
            )
            row_id = int(cur.lastrowid)
    else:
        raw_conn = getattr(session_repo, "conn", None) or getattr(session_repo, "connection", None)
        if isinstance(raw_conn, sqlite3.Connection):
            cur = raw_conn.execute(
                "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, lock_secret_hash, status) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                (int(profile_id), start_time, end_time, lock_type, lock_secret_hash, status),
            )
            raw_conn.commit()
            row_id = int(cur.lastrowid)
        else:
            db_path_val = getattr(session_repo, "db_path", None) or os.environ.get("FOCUSFORGE_DB_PATH")
            assert db_path_val, "Cannot resolve test DB path for FocusSession insertion"
            tmp_conn = open_sqlite_conn(Path(db_path_val))
            try:
                cur = tmp_conn.execute(
                    "INSERT INTO FOCUS_SESSIONS (profile_id, start_time, end_time, lock_type, lock_secret_hash, status) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    (int(profile_id), start_time, end_time, lock_type, lock_secret_hash, status),
                )
                tmp_conn.commit()
                row_id = int(cur.lastrowid)
            finally:
                tmp_conn.close()

    for getter_name in ("get_by_id", "get"):
        getter = getattr(session_repo, getter_name, None)
        if callable(getter):
            return getter(row_id)
    return models.FocusSession(
        id=row_id,
        profile_id=int(profile_id),
        start_time=start_time,
        end_time=end_time,
        lock_type=lock_type,
        lock_secret_hash=lock_secret_hash,
        status=status,
    )


def repo_create_session(
    session_repo: Any,
    profile_id: int,
    start_time: str,
    end_time: str,
    lock_type: str = "NONE",
    lock_secret_hash: str = "",
    status: str = "ACTIVE",
) -> Any:
    for name in ("create", "add", "create_session"):
        fn = getattr(session_repo, name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            if "start_time" in sig.parameters and "end_time" in sig.parameters:
                res = call_with_signature(
                    fn,
                    profile_id=profile_id,
                    start_time=start_time,
                    end_time=end_time,
                    lock_type=lock_type,
                    lock_secret_hash=lock_secret_hash,
                    status=status,
                )
                return _unwrap_session_result(res)

    start_fn = getattr(session_repo, "start_session", None)
    models = require_module("focusforge.core.models")
    start_dt = models.parse_utc(start_time)
    end_dt = models.parse_utc(end_time)
    duration_seconds = int(round((end_dt - start_dt).total_seconds()))

    if callable(start_fn) and status == "ACTIVE" and not lock_secret_hash and 1 <= duration_seconds <= 7 * 86400:
        sig = inspect.signature(start_fn)
        if "now" in sig.parameters:
            res = call_with_signature(
                start_fn,
                profile_id=profile_id,
                duration_seconds=duration_seconds,
                lock_type=lock_type,
                now=start_dt,
            )
            return _unwrap_session_result(res)

    return _insert_session_row_directly(
        session_repo,
        profile_id=profile_id,
        start_time=start_time,
        end_time=end_time,
        lock_type=lock_type,
        lock_secret_hash=lock_secret_hash,
        status=status,
    )


def repo_get_active_session(session_repo: Any, profile_id: int = 1) -> Any:
    for name in ("get_active", "get_active_session"):
        fn = getattr(session_repo, name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            if "profile_id" in sig.parameters:
                return fn(profile_id=profile_id)
            return fn()
    raise AttributeError("SessionRepository lacks get_active / get_active_session")


def repo_update_session_status(
    session_repo: Any,
    session_id: int,
    status: str,
    *,
    secret: str | None = None,
) -> Any:
    for name in ("update_status", "set_status", "mark_status"):
        fn = getattr(session_repo, name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            if "session_id" in sig.parameters:
                return fn(session_id=session_id, status=status)
            if "id" in sig.parameters:
                return fn(id=session_id, status=status)
            return fn(session_id, status)
    if status == "COMPLETED":
        for name in ("mark_completed", "complete"):
            fn = getattr(session_repo, name, None)
            if callable(fn):
                return call_with_signature(fn, session_id=session_id, id=session_id)
        unlock_fn = getattr(session_repo, "unlock_session", None)
        get_fn = getattr(session_repo, "get_by_id", None) or getattr(session_repo, "get", None)
        if callable(unlock_fn) and callable(get_fn):
            models = require_module("focusforge.core.models")
            sess = get_fn(session_id)
            after_end = models.parse_utc(sess.end_time) + timedelta(seconds=1)
            return call_with_signature(unlock_fn, session_id=session_id, secret=secret, now=after_end)
        reconcile_fn = getattr(session_repo, "reconcile_expired", None)
        if callable(reconcile_fn) and callable(get_fn):
            models = require_module("focusforge.core.models")
            sess = get_fn(session_id)
            after_end = models.parse_utc(sess.end_time) + timedelta(seconds=1)
            return call_with_signature(reconcile_fn, now=after_end)
    if status == "UNLOCKED":
        for name in ("mark_unlocked", "unlock", "unlock_session"):
            fn = getattr(session_repo, name, None)
            if callable(fn):
                return call_with_signature(fn, session_id=session_id, id=session_id, secret=secret)
    raise AttributeError(f"{type(session_repo).__name__} lacks update_status / unlock_session")


def start_api_server_adapter(db_path: Path, port: int, **extra: Any) -> Any:
    """Start LocalApiServer on 127.0.0.1:<port> and return server handle with .stop()/.shutdown()."""
    mod = require_module("focusforge.service.api_server")
    cls = getattr(mod, "LocalApiServer")
    srv = call_with_signature(cls, db_path=db_path, host="127.0.0.1", port=port, **extra)
    for m_name in ("start", "serve_in_thread", "start_background"):
        m = getattr(srv, m_name, None)
        if callable(m):
            m()
            break
    return srv


def stop_server_adapter(srv: Any) -> None:
    for m_name in ("stop", "shutdown", "close", "server_close"):
        m = getattr(srv, m_name, None)
        if callable(m):
            try:
                m()
            except Exception:
                pass


def start_ipc_server_adapter(db_path: Path, pipe_name: str, hosts_path: Path | None = None, **extra: Any) -> Any:
    """Start Named Pipe IPC server on unique pipe_name."""
    mod = require_module("focusforge.service.ipc")
    cls = getattr(mod, "IpcServer", None) or getattr(mod, "NamedPipeServer", None) or getattr(mod, "FocusForgeIpcServer", None)
    assert cls is not None, "focusforge.service.ipc lacks IpcServer/NamedPipeServer"
    srv = call_with_signature(cls, db_path=db_path, pipe_name=pipe_name, hosts_path=hosts_path, **extra)
    for m_name in ("start", "serve_in_thread", "start_background"):
        m = getattr(srv, m_name, None)
        if callable(m):
            m()
            break
    return srv

