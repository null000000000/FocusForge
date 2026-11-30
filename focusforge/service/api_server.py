"""Local loopback HTTP API server on 127.0.0.1:48921 for extension policy & heartbeat."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import threading
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from focusforge.core.config import DEFAULT_API_HOST, DEFAULT_API_PORT
from focusforge.core.models import PolicySnapshot, SessionStatus, format_utc, utc_now

logger = logging.getLogger(__name__)

MAX_HEARTBEAT_BYTES = 65536


class _FocusForgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def _serialize_contract(obj: PolicySnapshot | SessionStatus | Mapping[str, Any]) -> dict[str, Any]:
    if hasattr(obj, "to_dict"):
        return obj.to_dict()  # type: ignore[return-value]
    return dict(obj)


class LocalApiServer:
    """Serves read-only GET /policy, GET /status, and POST /heartbeat over loopback HTTP."""

    def __init__(
        self,
        policy_provider: Callable[[], PolicySnapshot | Mapping[str, Any]],
        status_provider: Callable[[], SessionStatus | Mapping[str, Any]],
        on_heartbeat: Callable[[dict[str, Any]], None] | None = None,
        host: str = DEFAULT_API_HOST,
        port: int = DEFAULT_API_PORT,
    ) -> None:
        self._policy_provider = policy_provider
        self._status_provider = status_provider
        self._on_heartbeat = on_heartbeat
        self._host = host
        self._port = int(port)
        self._server: _FocusForgeHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def host(self) -> str:
        if self._server is not None:
            return str(self._server.server_address[0])
        return self._host

    @property
    def port(self) -> int:
        if self._server is not None:
            return int(self._server.server_address[1])
        return self._port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def is_running(self) -> bool:
        return self._server is not None

    def start(self) -> None:
        with self._lock:
            if self._server is not None:
                return
            parent = self

            class Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    logger.debug("HTTP %s", format % args)

                def _allowed_origin(self) -> str | None:
                    origin = (self.headers.get("Origin") or "").strip()
                    if origin.startswith("chrome-extension://") or origin.startswith("http://127.0.0.1"):
                        return origin
                    return None

                def _send_json(
                    self,
                    code: int,
                    payload: dict[str, Any],
                    extra_headers: Mapping[str, str] | None = None,
                ) -> None:
                    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    allowed_origin = self._allowed_origin()
                    if allowed_origin:
                        self.send_header("Access-Control-Allow-Origin", allowed_origin)
                        self.send_header("Vary", "Origin")
                    if extra_headers:
                        for k, v in extra_headers.items():
                            self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)

                def _send_method_not_allowed(self, allowed: str) -> None:
                    self._send_json(
                        405,
                        {"ok": False, "error": "Method not allowed"},
                        extra_headers={"Allow": allowed},
                    )

                def _send_not_found(self) -> None:
                    self._send_json(404, {"ok": False, "error": "Not found"})

                def do_OPTIONS(self) -> None:  # noqa: N802
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.send_header("Cache-Control", "no-store")
                    allowed_origin = self._allowed_origin()
                    if allowed_origin:
                        self.send_header("Access-Control-Allow-Origin", allowed_origin)
                        self.send_header("Vary", "Origin")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Content-Type")
                    self.end_headers()

                def do_GET(self) -> None:  # noqa: N802
                    path = urlsplit(self.path).path
                    if path == "/policy":
                        self._send_json(200, _serialize_contract(parent._policy_provider()))
                    elif path == "/status":
                        self._send_json(200, _serialize_contract(parent._status_provider()))
                    elif path == "/heartbeat":
                        self._send_method_not_allowed("POST")
                    else:
                        self._send_not_found()

                def _drain_body(self) -> None:
                    try:
                        n = int(self.headers.get("Content-Length", "0") or "0")
                        if 0 < n <= 65536:
                            self.rfile.read(n)
                    except Exception:
                        pass

                def do_POST(self) -> None:  # noqa: N802
                    path = urlsplit(self.path).path
                    if path in ("/policy", "/status"):
                        self._drain_body()
                        self._send_method_not_allowed("GET")
                        return
                    if path != "/heartbeat":
                        self._drain_body()
                        self._send_not_found()
                        return

                    raw_len = self.headers.get("Content-Length")
                    if raw_len is None:
                        self._send_json(400, {"ok": False, "error": "Missing Content-Length"})
                        return
                    try:
                        length = int(raw_len)
                    except ValueError:
                        self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                        return
                    if length < 0:
                        self._send_json(400, {"ok": False, "error": "Negative Content-Length"})
                        return
                    if length > MAX_HEARTBEAT_BYTES:
                        self.close_connection = True
                        self._send_json(
                            413,
                            {"ok": False, "error": "Payload too large"},
                            extra_headers={"Connection": "close"},
                        )
                        return

                    raw_body = self.rfile.read(length) if length > 0 else b""
                    if not raw_body:
                        self._send_json(400, {"ok": False, "error": "Empty heartbeat body"})
                        return
                    try:
                        parsed = json.loads(raw_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        self._send_json(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
                        return
                    if not isinstance(parsed, dict):
                        self._send_json(
                            400, {"ok": False, "error": "Heartbeat payload must be a JSON object"}
                        )
                        return

                    if parent._on_heartbeat is not None:
                        parent._on_heartbeat(parsed)

                    snap = _serialize_contract(parent._policy_provider())
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "session_active": bool(snap.get("session_active", False)),
                            "server_time_utc": format_utc(utc_now()),
                        },
                    )

                def _handle_unsupported(self) -> None:
                    path = urlsplit(self.path).path
                    if path in ("/policy", "/status"):
                        self._send_method_not_allowed("GET")
                    elif path == "/heartbeat":
                        self._send_method_not_allowed("POST")
                    else:
                        self._send_not_found()

                def do_PUT(self) -> None:  # noqa: N802
                    self._handle_unsupported()

                def do_DELETE(self) -> None:  # noqa: N802
                    self._handle_unsupported()

                def do_PATCH(self) -> None:  # noqa: N802
                    self._handle_unsupported()

            self._server = _FocusForgeHTTPServer((self._host, self._port), Handler)
            self._thread = threading.Thread(
                target=self._server.serve_forever, name="ff-local-api", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            srv = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        if thread is not None:
            thread.join(timeout=3.0)

    def __enter__(self) -> LocalApiServer:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()
