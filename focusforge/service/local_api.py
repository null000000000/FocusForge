"""Lightweight local HTTP API server for Browser Extension & UI communication."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Optional

from focusforge.core.config import DEFAULT_API_HOST, DEFAULT_API_PORT
from focusforge.core.models import utc_now


class LocalApiServer:
    """Serves /policy, /status, /health, and accepts POST /heartbeat."""

    def __init__(
        self,
        get_policy_fn: Callable[[], dict],
        get_status_fn: Callable[[], dict],
        on_heartbeat_fn: Optional[Callable[[dict], None]] = None,
        host: str = DEFAULT_API_HOST,
        port: int = DEFAULT_API_PORT,
    ) -> None:
        self._get_policy = get_policy_fn
        self._get_status = get_status_fn
        self._on_heartbeat = on_heartbeat_fn
        self._host = host
        self._port = port
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._server is not None:
            return int(self._server.server_address[1])
        return self._port

    def start(self) -> None:
        if self._server is not None:
            return
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return  # Suppress noisy stdout logging

            def _send_json(self, code: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                origin = self.headers.get("Origin", "")
                if origin.startswith("chrome-extension://") or origin.startswith("http://127.0.0.1"):
                    self.send_header("Access-Control-Allow-Origin", origin)
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self) -> None:  # noqa: N802
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/health":
                    self._send_json(200, {"ok": True, "timestamp_utc": utc_now().isoformat()})
                elif path == "/policy":
                    self._send_json(200, parent._get_policy())
                elif path == "/status":
                    self._send_json(200, parent._get_status())
                else:
                    self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/heartbeat":
                    length = int(self.headers.get("Content-Length", "0") or "0")
                    raw = self.rfile.read(length) if length > 0 else b"{}"
                    try:
                        data = json.loads(raw.decode("utf-8"))
                    except Exception:
                        data = {}
                    if parent._on_heartbeat:
                        parent._on_heartbeat(data)
                    self._send_json(200, {"ok": True})
                else:
                    self._send_json(404, {"error": "Not found"})

        self._server = ThreadingHTTPServer((self._host, self._port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self._thread = None
