"""Single-instance FocusForge background enforcement daemon (pythonw.exe / Session 1)."""

from __future__ import annotations

import argparse
import ctypes
from datetime import datetime
import logging
import os
from pathlib import Path
import signal
import sys
import threading
from typing import Any, Callable

# Ensure FocusForge project root is importable if daemon.py is invoked directly by path
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from focusforge.core.config import (  # noqa: E402
    DB_FILENAME,
    DEFAULT_API_HOST,
    DEFAULT_API_PORT,
    DEFAULT_PIPE_NAME,
    get_default_db_path,
)
from focusforge.core.database import Database  # noqa: E402
from focusforge.core.models import (  # noqa: E402
    FocusForgeError,
    PolicySnapshot,
    SessionStatus,
    parse_utc,
    utc_now,
)
from focusforge.core.repositories import (  # noqa: E402
    AllowedAppRepository,
    ProfileRepository,
    SessionRepository,
    WebRuleRepository,
    build_policy_snapshot,
    build_session_status,
)
from focusforge.service.api_server import LocalApiServer  # noqa: E402
from focusforge.service.app_enforcer import AppEnforcer  # noqa: E402
from focusforge.service.hosts_enforcer import HostsEnforcer  # noqa: E402
from focusforge.service.ipc import IPCCommandDispatcher, IPCServer  # noqa: E402
from focusforge.service.tamper_guard import (  # noqa: E402
    DEFAULT_HEARTBEAT_TIMEOUT_SECONDS,
    TamperGuard,
)

if os.name == "nt":
    import win32api
    import win32event
    import winerror

logger = logging.getLogger(__name__)

DEFAULT_MUTEX_NAME = r"Local\FocusForgeDaemon"


class DaemonAlreadyRunningError(FocusForgeError):
    """Raised when another FocusForgeDaemon instance holds the single-instance mutex."""


def is_process_elevated() -> bool:
    """Return True if the current process has Administrator privileges on Windows."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class FocusForgeDaemon:
    """Coordinates SQLite state, AppEnforcer, HostsEnforcer, TamperGuard, HTTP API, and Named Pipe IPC."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        hosts_path: str | Path | None = None,
        *,
        data_dir: str | Path | None = None,
        backup_path: str | Path | None = None,
        api_host: str = DEFAULT_API_HOST,
        api_port: int = DEFAULT_API_PORT,
        pipe_name: str = DEFAULT_PIPE_NAME,
        mutex_name: str | None = DEFAULT_MUTEX_NAME,
        poll_interval_seconds: float = 1.5,
        heartbeat_timeout_seconds: float = DEFAULT_HEARTBEAT_TIMEOUT_SECONDS,
        app_enforcer: AppEnforcer | None = None,
        hosts_enforcer: HostsEnforcer | None = None,
        process_names_fn: Callable[[], set[str]] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        resolved_db_path: Path
        if db_path is not None:
            resolved_db_path = Path(db_path)
        elif data_dir is not None:
            resolved_db_path = Path(data_dir) / DB_FILENAME
        else:
            resolved_db_path = get_default_db_path()

        backup_dir: Path | None = None
        if backup_path is None:
            if data_dir is not None:
                backup_dir = Path(data_dir)
            elif db_path is not None:
                backup_dir = resolved_db_path.parent

        self._now_fn = now_fn or utc_now
        self._poll_interval = max(0.05, float(poll_interval_seconds))
        self._mutex_name = mutex_name
        self._mutex_handle: int | None = None

        self.db = Database(resolved_db_path)
        self.db.initialize(seed=True)
        self.db_lock = threading.Lock()

        self.profiles = ProfileRepository(self.db)
        self.apps = AllowedAppRepository(self.db)
        self.web_rules = WebRuleRepository(self.db)
        self.sessions = SessionRepository(self.db)

        self.app_enforcer = app_enforcer or AppEnforcer(self_pids={os.getpid()})
        self.hosts_enforcer = hosts_enforcer or HostsEnforcer(
            hosts_path=hosts_path,
            backup_path=backup_path,
            backup_dir=backup_dir,
        )
        self.tamper_guard = TamperGuard(
            db=self.db,
            db_lock=self.db_lock,
            hosts_enforcer=self.hosts_enforcer,
            heartbeat_timeout_seconds=heartbeat_timeout_seconds,
            process_names_fn=process_names_fn,
            now_fn=self._now_fn,
        )

        self._stop_event = threading.Event()
        self._loop_thread: threading.Thread | None = None
        self._running = False
        self._lifecycle_lock = threading.Lock()

        self.api_server = LocalApiServer(
            policy_provider=self.get_policy_snapshot,
            status_provider=self.get_status,
            on_heartbeat=self.tamper_guard.record_heartbeat,
            host=api_host,
            port=api_port,
        )
        self.ipc_dispatcher = IPCCommandDispatcher(
            db=self.db,
            db_lock=self.db_lock,
            status_provider=self.get_status,
            on_policy_change=self._on_policy_change,
        )
        self.ipc_server = IPCServer(
            handler=self.ipc_dispatcher,
            pipe_name=pipe_name,
        )

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def api_port(self) -> int:
        return self.api_server.port

    @property
    def pipe_name(self) -> str:
        return self.ipc_server.pipe_name

    def _acquire_mutex(self) -> None:
        if os.name != "nt" or not self._mutex_name:
            return
        handle = win32event.CreateMutex(None, False, self._mutex_name)
        err = win32api.GetLastError()
        if err == winerror.ERROR_ALREADY_EXISTS:
            try:
                win32api.CloseHandle(handle)
            except Exception:
                pass
            raise DaemonAlreadyRunningError(
                f"FocusForgeDaemon is already running (mutex={self._mutex_name!r})"
            )
        self._mutex_handle = handle

    def _release_mutex(self) -> None:
        if os.name != "nt":
            return
        handle = self._mutex_handle
        self._mutex_handle = None
        if handle is not None:
            try:
                win32api.CloseHandle(handle)
            except Exception:
                pass

    def get_policy_snapshot(self) -> PolicySnapshot:
        """Build the current 12-field PolicySnapshot safely under db_lock."""
        now = parse_utc(self._now_fn())
        with self.db_lock:
            active = self.sessions.get_active(now=now)
            profile = self.profiles.get_default()
            rules = self.web_rules.list_by_profile(profile.id)
        return build_policy_snapshot(profile, rules, active, now=now)

    def get_status(self) -> SessionStatus:
        """Build the current 16-field SessionStatus safely under db_lock."""
        now = parse_utc(self._now_fn())
        with self.db_lock:
            active = self.sessions.get_active(now=now)
            profile = self.profiles.get_default()
        tamper = self.tamper_guard.get_snapshot_state()
        return build_session_status(
            profile,
            active,
            service_running=True,
            service_pid=os.getpid(),
            is_elevated=is_process_elevated(),
            hosts_status=tamper.hosts_status,
            extension_connected=tamper.extension_connected,
            last_extension_heartbeat_utc=tamper.last_extension_heartbeat_utc,
            tamper_warnings=tamper.tamper_warnings,
            now=now,
        )

    def _get_status_dict(self) -> dict[str, Any]:
        return self.get_status().to_dict()

    def _on_policy_change(self, _event: str) -> None:
        """Immediately synchronize hosts file and tamper state after IPC mutations."""
        now = parse_utc(self._now_fn())
        with self.db_lock:
            active = self.sessions.get_active(now=now)
            profile = self.profiles.get_default()
            rules = self.web_rules.list_by_profile(profile.id)
        self.tamper_guard.sync_policy(active, profile, rules)

    def run_once(self, now: datetime | None = None) -> dict[str, Any]:
        """Run one deterministic enforcement & tamper-guard cycle."""
        current_now = parse_utc(now) if now is not None else parse_utc(self._now_fn())
        with self.db_lock:
            expired = self.sessions.reconcile_expired(now=current_now)
            active = self.sessions.get_active(now=current_now)
            profile = self.profiles.get_default()
            allowed_apps = self.apps.list_by_profile(profile.id)
            web_rules = self.web_rules.list_by_profile(profile.id)

        if active is not None:
            app_summary = self.app_enforcer.enforce_once(
                allowed_apps=allowed_apps,
                app_enforcement_mode=profile.app_enforcement_mode,
            )
            tamper_state = self.tamper_guard.evaluate_step(active, profile, web_rules)
            return {
                "session_active": True,
                "session_id": active.id,
                "expired_reconciled": expired,
                "app_actions": app_summary,
                "tamper_state": tamper_state,
            }

        tamper_state = self.tamper_guard.evaluate_step(None, profile, web_rules)
        return {
            "session_active": False,
            "session_id": None,
            "expired_reconciled": expired,
            "app_actions": None,
            "tamper_state": tamper_state,
        }

    tick = run_once

    def start(self) -> None:
        """Acquire single-instance mutex, recover startup state, and start API/IPC/loop."""
        with self._lifecycle_lock:
            if self._running:
                return
            self._acquire_mutex()
            try:
                self.tamper_guard.recover_on_startup()
                self.api_server.start()
                self.ipc_server.start()
                self._stop_event.clear()
                self._running = True
                self._loop_thread = threading.Thread(
                    target=self._run_loop, name="ff-daemon-loop", daemon=True
                )
                self._loop_thread.start()
            except Exception:
                self._running = False
                try:
                    self.ipc_server.stop()
                except Exception:
                    pass
                try:
                    self.api_server.stop()
                except Exception:
                    pass
                self._release_mutex()
                raise

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception:
                logger.exception("Unhandled error in daemon enforcement loop")
            self._stop_event.wait(self._poll_interval)

    def serve_forever(self) -> None:
        """Start the daemon and block until stop() or signal interruption."""
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(0.5)
        finally:
            self.stop()

    def stop(self) -> None:
        """Stop servers and loop cleanly WITHOUT unlocking an active session or stripping active hosts."""
        with self._lifecycle_lock:
            self._running = False
            self._stop_event.set()
            loop_thread = self._loop_thread
            self._loop_thread = None

        if loop_thread is not None:
            loop_thread.join(timeout=3.0)
        try:
            self.ipc_server.stop()
        finally:
            try:
                self.api_server.stop()
            finally:
                self._release_mutex()

    def __enter__(self) -> FocusForgeDaemon:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for launching the FocusForge background daemon."""
    parser = argparse.ArgumentParser(description="FocusForge background enforcement daemon")
    parser.add_argument("--data-dir", default=None, help="Override FocusForge data directory")
    parser.add_argument("--db-path", default=None, help="Override SQLite database path")
    parser.add_argument("--hosts-path", default=None, help="Override hosts file path")
    parser.add_argument("--api-host", default=DEFAULT_API_HOST, help="HTTP loopback host")
    parser.add_argument("--api-port", type=int, default=DEFAULT_API_PORT, help="HTTP loopback port")
    parser.add_argument("--pipe-name", default=DEFAULT_PIPE_NAME, help="Windows Named Pipe name")
    parser.add_argument("--mutex-name", default=DEFAULT_MUTEX_NAME, help="Windows Named Mutex name")
    parser.add_argument(
        "--poll-interval", type=float, default=1.5, help="Enforcement polling interval (seconds)"
    )
    parser.add_argument(
        "--once", action="store_true", help="Run startup recovery and a single tick, then exit"
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        daemon = FocusForgeDaemon(
            db_path=args.db_path,
            hosts_path=args.hosts_path,
            data_dir=args.data_dir,
            api_host=args.api_host,
            api_port=args.api_port,
            pipe_name=args.pipe_name,
            mutex_name=args.mutex_name,
            poll_interval_seconds=args.poll_interval,
        )
    except Exception as exc:
        logger.error("Failed to initialize FocusForgeDaemon: %s", exc)
        return 1

    if args.once:
        try:
            daemon.tamper_guard.recover_on_startup()
            daemon.run_once()
            return 0
        except Exception as exc:
            logger.error("Daemon single tick failed: %s", exc)
            return 1

    def _signal_handler(_signum: int, _frame: Any) -> None:
        daemon._stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _signal_handler)
            except Exception:
                pass

    try:
        daemon.serve_forever()
    except DaemonAlreadyRunningError as exc:
        logger.warning("%s", exc)
        return 1
    except KeyboardInterrupt:
        daemon.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
