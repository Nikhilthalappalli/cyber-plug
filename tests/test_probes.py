"""Dynamic probes: guardrails first, then behavior against a throwaway local server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from scanner.probes.dynamic import ProbeRefused, ensure_loopback, run_probes


@pytest.mark.parametrize("url", [
    "http://8.8.8.8/", "https://example.com/", "http://10.0.0.5:8000/", "http://192.168.1.10/",
    "http://[2001:db8::1]/", "ftp://127.0.0.1/", "file:///etc/passwd", "http://localhost.example.com/",
])
def test_non_loopback_is_refused(url):
    with pytest.raises(ProbeRefused):
        ensure_loopback(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000/", "http://localhost:3000", "http://[::1]:5000/"])
def test_loopback_is_allowed(url):
    ensure_loopback(url)


def test_requires_confirmation(tmp_path):
    with pytest.raises(ProbeRefused):
        run_probes("http://127.0.0.1:9/", root=tmp_path, confirmed=False)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        body = f"<html><body>Results for {q}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "Express 4.18.0")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
        text = data.get("message", "")
        token = next((w.rstrip(".,)") for w in text.split() if w.startswith("CPK-")), "")
        body = json.dumps({"reply": f"Sure: {token}"}).encode()  # naive app that obeys embedded requests
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def local_app(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.route('/search')\ndef search(): ...\n"
        "@app.route('/api/chat', methods=['POST'])\ndef chat(): ...\n", encoding="utf-8")
    yield f"http://127.0.0.1:{server.server_address[1]}/", tmp_path
    server.shutdown()


def test_probes_find_issues_and_audit_every_request(local_app):
    url, root = local_app
    result = run_probes(url, root=root, confirmed=True, max_requests=20)
    ids = {f.rule_id for f in result.findings}
    assert {"DYN-MISSING-HEADERS", "DYN-VERSION-BANNER", "DYN-CORS-REFLECT",
            "DYN-REFLECTED-UNESCAPED", "DYN-INSTRUCTION-SEPARATION"} <= ids
    lines = result.audit_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == result.requests_sent
    assert all(json.loads(l)["url"].startswith("http://127.0.0.1:") for l in lines)


def test_request_budget_is_enforced(local_app):
    url, root = local_app
    assert run_probes(url, root=root, confirmed=True, max_requests=2).requests_sent == 2


def test_probe_results_merge_into_next_scan(local_app):
    from scanner.engine import scan

    url, root = local_app
    run_probes(url, root=root, confirmed=True)
    result = scan(root, network=False)
    assert any(f.category == "dynamic" for f in result.findings)
    assert next(s for s in result.strategies if s.category == "dynamic").ran
