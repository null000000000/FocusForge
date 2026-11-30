"""Windows Named Pipe Control IPC server, client, and command dispatcher."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
import threading
import time
from typing import Any, Callable, Mapping

from focusforge.core.config import DEFAULT_PIPE_NAME, DEFAULT_SESSION_DURATION_SECONDS
from focusforge.core.database import Database
from focusforge.core.models import (
    ActiveSessionExistsError,
    ConflictError,
    LockViolationError,
    NotFoundError,
    SessionStatus,
    ValidationError,
)
from focusforge.core.repositories import (
    AllowedAppRepository,
    ProfileRepository,
    SessionRepository,
    WebRuleRepository,
)

if os.name == "nt":
    import ntsecuritycon
    import pywintypes
    import win32api
    import win32event
    import win32file
    import win32pipe
    import win32security
    import winerror

logger = logging.getLogger(__name__)

PIPE_BUFFER_SIZE = 65536
READ_CHUNK_SIZE = 4096
DEFAULT_IO_TIMEOUT_MS = 10000


class IPCError(Exception):
    """Base exception for Named Pipe IPC failures."""


class IPCConnectionError(IPCError):
    """Raised when the IPC pipe cannot be connected or drops unexpectedly."""


class IPCTimeoutError(IPCError):
    """Raised when a Named Pipe connection or I/O operation times out."""


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field_name} must be an integer, got {value!r}")
    return int(value)


def _to_status_dict(status_obj: SessionStatus | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(status_obj, SessionStatus):
        return status_obj.to_dict()
    return dict(status_obj)


class IPCCommandDispatcher:
    """Dispatches JSON IPC commands against FocusForge repositories with lock serialization."""

    def __init__(
        self,
        db: Database,
        db_lock: threading.Lock,
        status_provider: Callable[[], SessionStatus | Mapping[str, Any]],
        on_policy_change: Callable[[str], None] | None = None,
    ) -> None:
        self._db = db
        self._db_lock = db_lock
        self._status_provider = status_provider
        self._on_policy_change = on_policy_change
        self._profiles = ProfileRepository(db)
        self._apps = AllowedAppRepository(db)
        self._rules = WebRuleRepository(db)
        self._sessions = SessionRepository(db)

    def _notify(self, event_name: str) -> None:
        if self._on_policy_change is not None:
            self._on_policy_change(event_name)

    def dispatch(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Execute one IPC command dictionary and return a structured JSON response."""
        try:
            if not isinstance(request, Mapping):
                raise ValidationError("IPC request must be a JSON object")
            cmd = request.get("cmd")
            if not isinstance(cmd, str) or not cmd.strip():
                raise ValidationError("IPC request must include a non-empty 'cmd' string")
            cmd = cmd.strip()

            if cmd == "get_status":
                return {"ok": True, "data": _to_status_dict(self._status_provider())}

            if cmd == "get_profile":
                with self._db_lock:
                    profile = self._profiles.get_default()
                    apps = self._apps.list_by_profile(profile.id)
                    rules = self._rules.list_by_profile(profile.id)
                return {
                    "ok": True,
                    "data": {
                        "profile": profile.to_dict(),
                        "allowed_apps": [a.to_dict() for a in apps],
                        "web_rules": [r.to_dict() for r in rules],
                    },
                }

            if cmd == "update_profile":
                mode = request.get("app_enforcement_mode")
                whitelist = request.get("web_whitelist_only")
                name = request.get("name")
                with self._db_lock:
                    profile = self._profiles.get_default()
                    updated = self._profiles.update(
                        profile.id,
                        app_enforcement_mode=mode,
                        web_whitelist_only=whitelist,
                        name=name,
                    )
                self._notify("profile_updated")
                return {"ok": True, "data": updated.to_dict()}

            if cmd == "add_allowed_app":
                display_name = request["display_name"]
                exe_name = request["exe_name"]
                exe_path = request.get("exe_path", "")
                if exe_path is None:
                    exe_path = ""
                allow_children = request.get("allow_children", True)
                with self._db_lock:
                    profile = self._profiles.get_default()
                    app = self._apps.add(
                        profile.id,
                        display_name=display_name,
                        exe_name=exe_name,
                        exe_path=str(exe_path),
                        allow_children=allow_children,
                    )
                self._notify("allowed_app_added")
                return {"ok": True, "data": app.to_dict()}

            if cmd == "remove_allowed_app":
                app_id = _require_int(request["app_id"], "app_id")
                with self._db_lock:
                    self._apps.remove(app_id)
                self._notify("allowed_app_removed")
                return {"ok": True, "data": {"removed_id": app_id}}

            if cmd == "add_web_rule":
                pattern = request["pattern"]
                rule_type = request["rule_type"]
                with self._db_lock:
                    profile = self._profiles.get_default()
                    rule = self._rules.add(profile.id, pattern=pattern, rule_type=rule_type)
                self._notify("web_rule_added")
                return {"ok": True, "data": rule.to_dict()}

            if cmd == "remove_web_rule":
                rule_id = _require_int(request["rule_id"], "rule_id")
                with self._db_lock:
                    self._rules.remove(rule_id)
                self._notify("web_rule_removed")
                return {"ok": True, "data": {"removed_id": rule_id}}

            if cmd == "start_session":
                duration_seconds = request.get(
                    "duration_seconds", DEFAULT_SESSION_DURATION_SECONDS
                )
                lock_type = request.get("lock_type", "NONE")
                lock_secret = request.get("lock_secret")
                with self._db_lock:
                    profile = self._profiles.get_default()
                    _session, generated_secret = self._sessions.start_session(
                        profile.id,
                        duration_seconds=duration_seconds,
                        lock_type=lock_type,
                        lock_secret=lock_secret,
                    )
                self._notify("session_started")
                return {
                    "ok": True,
                    "data": _to_status_dict(self._status_provider()),
                    "generated_secret": generated_secret,
                }

            if cmd == "unlock_session":
                secret = request.get("secret")
                raw_session_id = request.get("session_id")
                session_id = (
                    _require_int(raw_session_id, "session_id")
                    if raw_session_id is not None
                    else None
                )
                with self._db_lock:
                    updated = self._sessions.unlock_session(
                        session_id=session_id,
                        secret=secret,
                    )
                self._notify("session_ended")
                return {
                    "ok": True,
                    "data": _to_status_dict(self._status_provider()),
                    "session_status": updated.status,
                }

            if cmd == "launch_allowed_app":
                import shutil
                import subprocess
                from pathlib import Path

                app_id = _require_int(request["app_id"], "app_id")
                with self._db_lock:
                    app = self._apps.get_by_id(app_id)
                if app is None:
                    raise NotFoundError(f"AllowedApp {app_id} not found")
                raw_path = (app.exe_path or "").strip()
                if not raw_path:
                    found = shutil.which(app.exe_name)
                    if found:
                        raw_path = found
                if not raw_path:
                    raise ValidationError(
                        f"Executable path not configured for {app.display_name!r}. Re-add it via '+ Add .EXE' to set its path."
                    )
                target = Path(raw_path).resolve()
                if not target.is_file():
                    raise ValidationError(f"Executable path does not exist: {target}")
                subprocess.Popen([str(target)], shell=False)
                return {"ok": True, "data": {"launched_app_id": app.id, "exe_path": str(target)}}

            if cmd == "get_monitor_stats":
                from focusforge.core.models import parse_utc, utc_now

                with self._db_lock, self._db.connect() as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS monitor_events (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            event_type TEXT NOT NULL,
                            target TEXT NOT NULL,
                            detail TEXT NOT NULL DEFAULT '',
                            created_at TEXT NOT NULL
                        )
                        """
                    )
                    rows = conn.execute(
                        "SELECT event_type, target, detail, created_at FROM monitor_events ORDER BY id DESC LIMIT 20"
                    ).fetchall()
                    counts = conn.execute(
                        "SELECT event_type, COUNT(*) as cnt FROM monitor_events GROUP BY event_type"
                    ).fetchall()
                    sess_rows = conn.execute(
                        "SELECT start_time, end_time, status FROM focus_sessions"
                    ).fetchall()

                count_map = {r["event_type"]: int(r["cnt"]) for r in counts}
                blocked_apps = count_map.get("BLOCKED_APP", 0)
                blocked_web = count_map.get("BLOCKED_WEB", 0)
                allowed_events = count_map.get("ALLOWED_USE", 0)

                actual_focus_seconds = 0
                completed_sessions = 0
                interrupted_sessions = 0
                now = utc_now()
                for s in sess_rows:
                    st_str = s["status"]
                    if st_str == "COMPLETED":
                        completed_sessions += 1
                    elif st_str == "UNLOCKED":
                        interrupted_sessions += 1
                    try:
                        start_dt = parse_utc(s["start_time"])
                        end_dt = parse_utc(s["end_time"])
                        eff_end = min(end_dt, now) if st_str == "ACTIVE" else end_dt
                        if eff_end > start_dt:
                            actual_focus_seconds += int((eff_end - start_dt).total_seconds())
                    except Exception:
                        continue

                estimated_time_saved_min = (blocked_apps * 12) + (blocked_web * 5)
                total_events = blocked_apps + blocked_web + allowed_events
                focus_rate = 100.0 if total_events == 0 else round((allowed_events / total_events) * 100, 1)

                return {
                    "ok": True,
                    "data": {
                        "actual_focus_minutes": actual_focus_seconds // 60,
                        "completed_sessions": completed_sessions,
                        "interrupted_sessions": interrupted_sessions,
                        "blocked_apps": blocked_apps,
                        "blocked_web": blocked_web,
                        "time_saved_minutes": estimated_time_saved_min,
                        "focus_rate_pct": focus_rate,
                        "formula": "Estimated Time Saved = (Blocked Apps × 12m) + (Blocked Web × 5m)",
                        "recent_events": [
                            {
                                "event_type": r["event_type"],
                                "target": r["target"],
                                "detail": r["detail"],
                                "created_at": r["created_at"],
                            }
                            for r in rows
                        ],
                    },
                }

            raise ValidationError(f"Unknown IPC command: {cmd!r}")

        except ActiveSessionExistsError as exc:
            return {"ok": False, "error": str(exc), "error_type": "ActiveSessionExistsError"}
        except ConflictError as exc:
            return {"ok": False, "error": str(exc), "error_type": "ConflictError"}
        except NotFoundError as exc:
            return {"ok": False, "error": str(exc), "error_type": "NotFoundError"}
        except LockViolationError as exc:
            return {"ok": False, "error": str(exc), "error_type": "LockViolationError"}
        except ValidationError as exc:
            return {"ok": False, "error": str(exc), "error_type": "ValidationError"}
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            return {"ok": False, "error": str(exc), "error_type": "ValidationError"}
        except Exception as exc:
            logger.exception("Unhandled error in IPC dispatcher")
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}


def _build_current_user_security_attributes() -> Any:
    """Create SECURITY_ATTRIBUTES restricting pipe access to the current logged-on user SID."""
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
    )
    try:
        user_sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        win32api.CloseHandle(token)

    sd = win32security.SECURITY_DESCRIPTOR()
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user_sid
    )
    sd.SetSecurityDescriptorDacl(1, dacl, 0)

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _cancel_and_drain_overlapped(handle: int, ol: Any) -> None:
    """Cancel pending overlapped I/O and wait for completion before closing hEvent."""
    try:
        win32file.CancelIo(handle)
    except pywintypes.error:
        pass
    try:
        win32file.GetOverlappedResult(handle, ol, True)
    except pywintypes.error:
        pass


def _read_pipe_message_overlapped(
    handle: int, stop_event: int, timeout_ms: int = DEFAULT_IO_TIMEOUT_MS
) -> bytes:
    """Read a complete message-mode Named Pipe payload using overlapped I/O."""
    ol = pywintypes.OVERLAPPED()
    ol.hEvent = win32event.CreateEvent(None, True, False, None)
    chunks: list[bytes] = []
    try:
        while True:
            buf = win32file.AllocateReadBuffer(READ_CHUNK_SIZE)
            win32event.ResetEvent(ol.hEvent)
            try:
                hr, _ = win32file.ReadFile(handle, buf, ol)
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_MORE_DATA:
                    chunks.append(bytes(buf))
                    continue
                if exc.winerror == winerror.ERROR_IO_PENDING:
                    hr = winerror.ERROR_IO_PENDING
                else:
                    raise

            if hr == winerror.ERROR_MORE_DATA:
                chunks.append(bytes(buf))
                continue

            if hr == 0:
                try:
                    n = win32file.GetOverlappedResult(handle, ol, False)
                    chunks.append(bytes(buf[:n]))
                    break
                except pywintypes.error as exc:
                    if exc.winerror == winerror.ERROR_MORE_DATA:
                        chunks.append(bytes(buf))
                        continue
                    raise

            if hr == winerror.ERROR_IO_PENDING:
                wait_rc = win32event.WaitForMultipleObjects(
                    [stop_event, ol.hEvent], False, timeout_ms
                )
                if wait_rc == win32event.WAIT_OBJECT_0:
                    _cancel_and_drain_overlapped(handle, ol)
                    raise IPCConnectionError("IPC server stopping during read")
                if wait_rc == win32event.WAIT_TIMEOUT:
                    _cancel_and_drain_overlapped(handle, ol)
                    raise IPCTimeoutError("Timed out reading from IPC pipe")
                try:
                    n = win32file.GetOverlappedResult(handle, ol, False)
                    chunks.append(bytes(buf[:n]))
                    break
                except pywintypes.error as exc:
                    if exc.winerror == winerror.ERROR_MORE_DATA:
                        chunks.append(bytes(buf))
                        continue
                    raise

            raise IPCConnectionError(f"Unexpected ReadFile result code: {hr}")
    finally:
        win32api.CloseHandle(ol.hEvent)
    return b"".join(chunks)


def _write_pipe_message_overlapped(
    handle: int, payload: bytes, stop_event: int, timeout_ms: int = DEFAULT_IO_TIMEOUT_MS
) -> None:
    """Write a complete message-mode Named Pipe payload using overlapped I/O."""
    ol = pywintypes.OVERLAPPED()
    ol.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        hr, _ = win32file.WriteFile(handle, payload, ol)
        if hr == winerror.ERROR_IO_PENDING:
            wait_rc = win32event.WaitForMultipleObjects(
                [stop_event, ol.hEvent], False, timeout_ms
            )
            if wait_rc == win32event.WAIT_OBJECT_0:
                _cancel_and_drain_overlapped(handle, ol)
                raise IPCConnectionError("IPC server stopping during write")
            if wait_rc == win32event.WAIT_TIMEOUT:
                _cancel_and_drain_overlapped(handle, ol)
                raise IPCTimeoutError("Timed out writing to IPC pipe")
            win32file.GetOverlappedResult(handle, ol, False)
    finally:
        win32api.CloseHandle(ol.hEvent)


class IPCServer:
    """Overlapped multi-client Windows Named Pipe IPC server."""

    def __init__(
        self,
        handler: Callable[[Mapping[str, Any]], dict[str, Any]] | IPCCommandDispatcher,
        pipe_name: str = DEFAULT_PIPE_NAME,
        max_workers: int = 8,
    ) -> None:
        if os.name != "nt":
            raise RuntimeError("IPCServer requires Windows Named Pipes")
        self._handler_fn: Callable[[Mapping[str, Any]], dict[str, Any]] = (
            handler.dispatch if hasattr(handler, "dispatch") else handler  # type: ignore[assignment]
        )
        self.pipe_name = pipe_name
        self._max_workers = max(1, int(max_workers))
        self._stop_event: int | None = None
        self._accept_thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._ready_event = threading.Event()
        self._running = False
        self._lifecycle_lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._running:
                return
            self._ready_event.clear()
            self._stop_event = win32event.CreateEvent(None, True, False, None)
            self._executor = ThreadPoolExecutor(
                max_workers=self._max_workers, thread_name_prefix="ff-ipc"
            )
            self._running = True
            self._accept_thread = threading.Thread(
                target=self._accept_loop, name="ff-ipc-accept", daemon=True
            )
            self._accept_thread.start()

        if not self._ready_event.wait(timeout=3.0):
            self.stop()
            raise IPCError(f"IPCServer failed to initialize pipe {self.pipe_name}")

    def _create_pipe_instance(self, sa: Any) -> int:
        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
            win32pipe.PIPE_TYPE_MESSAGE
            | win32pipe.PIPE_READMODE_MESSAGE
            | win32pipe.PIPE_WAIT,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            sa,
        )

    def _accept_loop(self) -> None:
        assert self._stop_event is not None
        sa = _build_current_user_security_attributes()
        while True:
            stop_rc = win32event.WaitForSingleObject(self._stop_event, 0)
            if stop_rc == win32event.WAIT_OBJECT_0:
                break

            pipe_handle = self._create_pipe_instance(sa)
            self._ready_event.set()
            ol = pywintypes.OVERLAPPED()
            ol.hEvent = win32event.CreateEvent(None, True, False, None)
            connected = False
            try:
                try:
                    hr = win32pipe.ConnectNamedPipe(pipe_handle, ol)
                except pywintypes.error as exc:
                    if exc.winerror == winerror.ERROR_PIPE_CONNECTED:
                        hr = 0
                    elif exc.winerror == winerror.ERROR_IO_PENDING:
                        hr = winerror.ERROR_IO_PENDING
                    else:
                        raise

                if hr in (0, winerror.ERROR_PIPE_CONNECTED):
                    connected = True
                elif hr == winerror.ERROR_IO_PENDING:
                    wait_rc = win32event.WaitForMultipleObjects(
                        [self._stop_event, ol.hEvent], False, win32event.INFINITE
                    )
                    if wait_rc == win32event.WAIT_OBJECT_0:
                        _cancel_and_drain_overlapped(pipe_handle, ol)
                        break
                    win32file.GetOverlappedResult(pipe_handle, ol, False)
                    connected = True
            except Exception:
                logger.exception("Error in IPCServer accept loop")
            finally:
                win32api.CloseHandle(ol.hEvent)
                if not connected:
                    try:
                        win32api.CloseHandle(pipe_handle)
                    except Exception:
                        pass

            if connected:
                executor = self._executor
                if executor is not None:
                    executor.submit(self._handle_client, pipe_handle)
                else:
                    try:
                        win32api.CloseHandle(pipe_handle)
                    except Exception:
                        pass

    def _handle_client(self, pipe_handle: int) -> None:
        assert self._stop_event is not None
        try:
            raw_bytes = _read_pipe_message_overlapped(pipe_handle, self._stop_event)
            try:
                req_obj = json.loads(raw_bytes.decode("utf-8"))
                response = self._handler_fn(req_obj)
            except json.JSONDecodeError as exc:
                response = {
                    "ok": False,
                    "error": f"Invalid JSON request: {exc}",
                    "error_type": "ValidationError",
                }
            except Exception as exc:
                response = {
                    "ok": False,
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                }

            resp_bytes = json.dumps(response, ensure_ascii=False).encode("utf-8")
            _write_pipe_message_overlapped(pipe_handle, resp_bytes, self._stop_event)
            try:
                win32file.FlushFileBuffers(pipe_handle)
            except Exception:
                pass
        except Exception:
            logger.debug("IPC client handling terminated", exc_info=True)
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe_handle)
            except Exception:
                pass
            try:
                win32api.CloseHandle(pipe_handle)
            except Exception:
                pass

    def stop(self, timeout: float = 3.0) -> None:
        with self._lifecycle_lock:
            if not self._running and self._stop_event is None:
                return
            self._running = False
            if self._stop_event is not None:
                win32event.SetEvent(self._stop_event)
            accept_thread = self._accept_thread
            self._accept_thread = None

        if accept_thread is not None:
            accept_thread.join(timeout=timeout)

        with self._lifecycle_lock:
            if self._executor is not None:
                self._executor.shutdown(wait=True)
                self._executor = None
            if self._stop_event is not None:
                win32api.CloseHandle(self._stop_event)
                self._stop_event = None

    def __enter__(self) -> IPCServer:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()


class IPCClient:
    """Synchronous Windows Named Pipe IPC client."""

    def __init__(
        self,
        pipe_name: str = DEFAULT_PIPE_NAME,
        timeout_seconds: float = 5.0,
    ) -> None:
        if os.name != "nt":
            raise RuntimeError("IPCClient requires Windows Named Pipes")
        self.pipe_name = pipe_name
        self.timeout_seconds = max(0.1, float(timeout_seconds))

    def request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Send a JSON command request and return the parsed JSON response dict."""
        req_bytes = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
        deadline = time.monotonic() + self.timeout_seconds
        handle: int | None = None

        while True:
            try:
                handle = win32file.CreateFile(
                    self.pipe_name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None,
                )
                break
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_PIPE_BUSY:
                    remaining_ms = int((deadline - time.monotonic()) * 1000)
                    if remaining_ms <= 0:
                        raise IPCTimeoutError(
                            f"Timed out waiting for busy pipe {self.pipe_name}"
                        ) from exc
                    try:
                        win32pipe.WaitNamedPipe(self.pipe_name, remaining_ms)
                    except pywintypes.error as wait_exc:
                        if time.monotonic() >= deadline:
                            raise IPCTimeoutError(
                                f"Timed out waiting for pipe {self.pipe_name}"
                            ) from wait_exc
                    continue
                if exc.winerror == winerror.ERROR_FILE_NOT_FOUND:
                    raise IPCConnectionError(
                        f"FocusForge IPC pipe not available: {self.pipe_name}"
                    ) from exc
                raise IPCConnectionError(f"Failed to open IPC pipe: {exc}") from exc

        try:
            win32pipe.SetNamedPipeHandleState(
                handle, win32pipe.PIPE_READMODE_MESSAGE, None, None
            )
            win32file.WriteFile(handle, req_bytes)

            chunks: list[bytes] = []
            while True:
                try:
                    hr, data = win32file.ReadFile(handle, PIPE_BUFFER_SIZE)
                    chunks.append(bytes(data))
                    if hr == 0:
                        break
                    if hr == winerror.ERROR_MORE_DATA:
                        continue
                    break
                except pywintypes.error as exc:
                    if exc.winerror == winerror.ERROR_MORE_DATA:
                        # Fallback if pywin32 surfaces ERROR_MORE_DATA as exception
                        raise IPCConnectionError(
                            "Unexpected ERROR_MORE_DATA exception during sync read"
                        ) from exc
                    raise IPCConnectionError(f"Pipe read failed: {exc}") from exc

            raw_response = b"".join(chunks).decode("utf-8")
            parsed = json.loads(raw_response)
            if not isinstance(parsed, dict):
                raise IPCError("Invalid non-object response from IPC server")
            return parsed
        finally:
            try:
                win32api.CloseHandle(handle)
            except Exception:
                pass


def send_ipc_request(
    payload: Mapping[str, Any],
    *,
    pipe_name: str = DEFAULT_PIPE_NAME,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Convenience one-shot helper for sending a Named Pipe IPC command."""
    return IPCClient(pipe_name=pipe_name, timeout_seconds=timeout_seconds).request(payload)
