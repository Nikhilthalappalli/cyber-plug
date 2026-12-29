"""P5: the live dashboard server (access control, read-only, pushes updates, real browser)."""

import http.client
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import ROOT, install_state
from observe import live as LV
from observe import state as S

FIX = Path(__file__).resolve().parent / "fixtures" / "observe"


@pytest.fixture
def project(tmp_path):
    d = tmp_path / "demo"
    (d / ".cyberplug" / "observe" / "sessions").mkdir(parents=True)
    install_state(d, json.loads((FIX / "sample_state.json").read_text(encoding="utf-8")))
    shutil.copy(FIX / "sample_events.jsonl", d / ".cyberplug" / "observe" / "sessions" / "sess-demo-1.jsonl")
    return d


@pytest.fixture
def srv(project, monkeypatch):
    monkeypatch.setattr(LV, "POLL_SECONDS", 0.1)
    s = LV.LiveServer(project).start()
    yield s
    s.stop()


def get(srv, path, token=True, host=None, method="GET"):
    conn = http.client.HTTPConnection(LV.HOST, srv.port, timeout=10)
    sep = "&" if "?" in path else "?"
    url = path + (f"{sep}t={srv.token}" if token else "")
    headers = {"Host": host} if host else {}
    conn.request(method, url, headers=headers)
    r = conn.getresponse()
    body = r.read()
    conn.close()
    return r, body


# --- access control -------------------------------------------------------------------

def test_binds_loopback_only(srv):
    assert srv.httpd.server_address[0] == "127.0.0.1"
    assert srv.url.startswith(f"http://127.0.0.1:{srv.port}/?t=")


@pytest.mark.parametrize("token", [False, "wrong"])
def test_token_required(srv, token):
    if token == "wrong":
        conn = http.client.HTTPConnection(LV.HOST, srv.port, timeout=10)
        conn.request("GET", "/state?t=" + "x" * len(srv.token))
        r = conn.getresponse()
        r.read()
    else:
        r, _ = get(srv, "/state", token=False)
    assert r.status == 403


def test_foreign_host_header_is_refused(srv):
    r, _ = get(srv, "/state", host=f"evil.example:{srv.port}")
    assert r.status == 421
    r, _ = get(srv, "/state", host=f"localhost:{srv.port}")
    assert r.status == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_read_only(srv, method):
    r, _ = get(srv, "/state", method=method)
    assert r.status == 405


def test_tokens_differ_per_server(project):
    a, b = LV.LiveServer(project), LV.LiveServer(project)
    try:
        assert a.token != b.token and len(a.token) >= 32
    finally:
        a.httpd.server_close()
        b.httpd.server_close()


# --- content ---------------------------------------------------------------------------

def test_page_is_live_with_tight_headers(srv):
    r, body = get(srv, "/")
    html = body.decode("utf-8")
    assert r.status == 200 and "connect-src 'self'" in html
    assert r.getheader("Cache-Control") == "no-store" and r.getheader("Referrer-Policy") == "no-referrer"
    assert r.getheader("X-Frame-Options") == "DENY" and "frame-ancestors 'none'" in r.getheader("Content-Security-Policy")
    assert r.getheader("Access-Control-Allow-Origin") is None
    assert srv.token not in html  # the page reads its token from its own address, never embeds it


def test_state_json(srv):
    r, body = get(srv, "/state")
    data = json.loads(body)
    assert r.status == 200 and data["live"] is True and data["state"]["features"][0]["id"] == "F-1"


def test_security_report_route(srv, project):
    r, _ = get(srv, "/security")
    assert r.status == 404
    (project / ".cyberplug" / "dashboard.html").write_text("<html>report</html>", encoding="utf-8")
    r, body = get(srv, "/security")
    assert r.status == 200 and b"report" in body
    assert json.loads(get(srv, "/state")[1])["security_report"] == "security"


def test_unknown_route_404(srv):
    assert get(srv, "/nope")[0].status == 404


# --- event stream -------------------------------------------------------------------------

def open_stream(srv):
    sock = socket.create_connection((LV.HOST, srv.port), timeout=10)
    sock.sendall(f"GET /events?t={srv.token} HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\n\r\n".encode())
    return sock


def read_until(sock, needle: bytes, seconds=10.0) -> bytes:
    buf, deadline = b"", time.time() + seconds
    sock.settimeout(0.5)
    while needle not in buf and time.time() < deadline:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        if not chunk:
            break
        buf += chunk
    return buf


def test_stream_says_hello_then_pushes_updates(srv, project):
    sock = open_stream(srv)
    try:
        head = read_until(sock, b"event: hello")
        assert b"200 OK" in head and b"text/event-stream" in head and b"event: hello" in head
        time.sleep(0.3)
        S.update(project, lambda st: S.upsert_bug(st, title="Live bug"))
        assert b"event: update" in read_until(sock, b"event: update")
    finally:
        sock.close()


def test_stream_cap(project, monkeypatch):
    monkeypatch.setattr(LV, "MAX_STREAMS", 1)
    monkeypatch.setattr(LV, "POLL_SECONDS", 0.1)
    s = LV.LiveServer(project).start()
    first = open_stream(s)
    try:
        assert b"event: hello" in read_until(first, b"event: hello")
        r, body = get(s, "/events")
        assert r.status == 503
    finally:
        first.close()
        s.stop()


def test_version_changes_with_timeline(project):
    before = LV.version(project)
    time.sleep(0.05)
    with open(project / ".cyberplug" / "observe" / "sessions" / "sess-demo-1.jsonl", "a", encoding="utf-8") as fh:
        fh.write("{}\n")
    assert LV.version(project) != before


# --- the CLI ------------------------------------------------------------------------------

def test_cli_serve_prints_link_and_serves(project):
    proc = subprocess.Popen([sys.executable, str(ROOT / "cyberplug.py"), "observe", "serve", str(project)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        lines = [proc.stdout.readline() for _ in range(2)]
        url = lines[1].strip()
        assert url.startswith("http://127.0.0.1:") and "?t=" in url
        hostport, query = url[len("http://"):].split("/", 1)
        conn = http.client.HTTPConnection(hostport, timeout=10)
        conn.request("GET", "/state" + query[query.index("?"):])
        assert conn.getresponse().status == 200
    finally:
        proc.terminate()
        proc.wait(timeout=10)


# --- a real browser connects and renders live (skipped without Chrome/Edge) ------------------

@pytest.fixture
def browser():
    from cdp import Browser, find_browser

    exe = find_browser()
    if exe is None:
        pytest.skip("no Chrome or Edge for a live browser test")
    b = Browser(exe)
    yield b
    b.close()


def test_browser_renders_live_page(srv, browser):
    browser.open(srv.url)
    # Wait for the event stream: it connects at its own pace after the page has loaded.
    assert browser.wait_for("document.getElementById('live').textContent.startsWith('Live')")
    assert browser.eval("document.getElementById('summary').textContent").startswith("In the last session")


def test_browser_start_waits_while_chrome_writes_its_port(tmp_path, monkeypatch):
    """On Windows the port file can exist but refuse to be read for a moment."""
    from cdp import read_port

    port_file = tmp_path / "DevToolsActivePort"
    assert read_port(port_file) is None
    port_file.write_text("")
    assert read_port(port_file) is None
    port_file.write_text("51")  # half written
    assert read_port(port_file) is None
    port_file.write_text("51234\n/devtools/browser/abc")
    assert read_port(port_file) == 51234

    def refuse(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", refuse)
    assert read_port(port_file) is None


TITLES = "Array.from(document.querySelectorAll('#bugs .title')).map(e => e.textContent).join('|')"


def test_browser_updates_while_open(srv, project, browser):
    """A change made while the page is open appears without a reload."""
    browser.open(srv.url)
    assert browser.wait_for("document.getElementById('live').textContent.startsWith('Live')")
    assert "Fixed in review" not in browser.eval(TITLES)
    browser.eval("document.querySelector('#bugs details').open = true")  # the reader's place is kept
    S.update(project, lambda st: S.upsert_bug(st, title="Fixed in review", severity="low"))
    assert browser.wait_for(f"{TITLES}.includes('Fixed in review')")
    assert browser.eval("document.getElementById('live').textContent").startswith("Live, updated")
    assert browser.eval("document.querySelector('#bugs details[data-key=\"b:B-1\"]').open") is True


def test_browser_catches_changes_made_before_it_connected(srv, project, monkeypatch, browser):
    """The state changes after the page is served but before its event stream connects."""
    original = srv.page

    def page_then_change():
        html = original()
        S.update(project, lambda st: S.upsert_bug(st, title="Appeared while loading", severity="high"))
        return html

    monkeypatch.setattr(srv, "page", page_then_change)
    browser.open(srv.url)
    assert browser.wait_for(f"{TITLES}.includes('Appeared while loading')")


def test_page_carries_its_version(srv, project):
    data = json.loads(get(srv, "/state")[1])
    assert data["version"] == LV.version(project)
