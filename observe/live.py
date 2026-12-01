"""Live dashboard server: serves the progress page and pushes a notice whenever the state changes.

Locked down on purpose, because the page shows prompts, commands and file paths:
  * binds to 127.0.0.1 only (refuses any other host);
  * every request must carry the random per-run token (?t=...), compared in constant time;
  * the Host header must be this loopback address and port (blocks DNS rebinding);
  * read-only: GET only, no CORS headers, no-store caching, no referrer, no framing;
  * at most MAX_STREAMS concurrent event streams.

Routes: /  (the page)  /state  (JSON payload)  /events  (server-sent events)  /security  (the
security report, when one exists). Stdlib only, so it can also run inside the MCP server process.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import capture as C
from . import state as S

HOST = "127.0.0.1"
MAX_STREAMS = 8
POLL_SECONDS = 1.0
HEARTBEAT_SECONDS = 15.0
LIVE_CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
            "connect-src 'self'; frame-ancestors 'none'")


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # browsers drop idle keep-alive connections; not an error
        import sys

        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def version(root: Path) -> str:
    """Changes whenever the state file or any session timeline changes."""
    parts = []
    try:
        parts.append(str(S.state_path(root).stat().st_mtime_ns))
    except OSError:
        parts.append("0")
    try:
        d = C.sessions_dir(root)
        parts.append(str(max((p.stat().st_mtime_ns for p in d.glob("*.jsonl")), default=0)))
    except OSError:
        parts.append("0")
    return "-".join(parts)


class LiveServer:
    def __init__(self, root: str | Path, port: int = 0):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise NotADirectoryError(f"not a directory: {self.root}")
        self.token = secrets.token_urlsafe(24)
        self.stopping = threading.Event()
        self.streams = threading.BoundedSemaphore(MAX_STREAMS)
        self.httpd = _QuietServer((HOST, port), _handler_for(self))
        self.port = self.httpd.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}/?t={self.token}"

    def start(self) -> "LiveServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="cyberplug-live", daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        self.httpd.serve_forever()

    def stop(self) -> None:
        self.stopping.set()
        self.httpd.shutdown()
        self.httpd.server_close()

    # --- content ---
    def payload(self) -> dict:
        from dashboard.observe_report import build_payload

        v = version(self.root)  # taken before reading, so a change during the read shows as a newer version
        p = build_payload(self.root)
        p["live"] = True
        p["version"] = v
        if p.get("security_report"):
            p["security_report"] = "security"  # the page appends its own ?t=
        return p

    def page(self) -> bytes:
        from dashboard.observe_report import render

        html = render(self.payload())
        html = html.replace("default-src 'none';", "default-src 'none'; connect-src 'self';", 1)
        return html.encode("utf-8")


def _handler_for(server: LiveServer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "cyber-plug-live"
        sys_version = ""

        def log_message(self, *args):  # never log request lines: they carry the token
            pass

        # --- guards ---
        def _allowed(self) -> bool:
            host = (self.headers.get("Host") or "").lower()
            if host not in (f"{HOST}:{server.port}", f"localhost:{server.port}"):
                self._send(421, b"wrong host\n", "text/plain; charset=utf-8")
                return False
            token = (parse_qs(urlsplit(self.path).query).get("t") or [""])[0]
            if not hmac.compare_digest(token.encode(), server.token.encode()):
                self._send(403, b"missing or wrong token\n", "text/plain; charset=utf-8")
                return False
            return True

        def _headers(self, status: int, ctype: str, length: int | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if length is not None:
                self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy", LIVE_CSP)
            self.end_headers()

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self._headers(status, ctype, len(body))
            self.wfile.write(body)

        # --- routes ---
        def do_GET(self):  # noqa: N802
            if not self._allowed():
                return
            route = urlsplit(self.path).path
            try:
                if route == "/":
                    self._send(200, server.page(), "text/html; charset=utf-8")
                elif route == "/state":
                    self._send(200, json.dumps(server.payload(), ensure_ascii=False).encode("utf-8"),
                               "application/json; charset=utf-8")
                elif route == "/events":
                    self._events()
                elif route == "/security":
                    report = server.root / S.STATE_DIR / "dashboard.html"
                    if report.is_file():
                        self._send(200, report.read_bytes(), "text/html; charset=utf-8")
                    else:
                        self._send(404, b"no security report yet\n", "text/plain; charset=utf-8")
                else:
                    self._send(404, b"not found\n", "text/plain; charset=utf-8")
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

        def _refuse(self):
            self._send(405, b"read-only\n", "text/plain; charset=utf-8")

        do_POST = do_PUT = do_DELETE = do_PATCH = _refuse  # noqa: N815

        def _events(self) -> None:
            if not server.streams.acquire(blocking=False):
                self._send(503, b"too many live views\n", "text/plain; charset=utf-8")
                return
            try:
                self.close_connection = True
                self._headers(200, "text/event-stream; charset=utf-8")
                self.wfile.write(b"retry: 3000\n\n")
                last, beat = version(server.root), time.monotonic()
                self.wfile.write(f"event: hello\ndata: {last}\n\n".encode())
                self.wfile.flush()
                while not server.stopping.wait(POLL_SECONDS):
                    now = version(server.root)
                    if now != last:
                        last = now
                        self.wfile.write(f"event: update\ndata: {now}\n\n".encode())
                        self.wfile.flush()
                        beat = time.monotonic()
                    elif time.monotonic() - beat > HEARTBEAT_SECONDS:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        beat = time.monotonic()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                server.streams.release()

    return Handler
