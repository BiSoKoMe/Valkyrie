"""Tests for valkyrie.ipc — the loopback control client.

A tiny stdlib HTTP server stands in for ValkyrieService's control API so the
client is exercised end to end (reachability, JSON parsing, token-gated control,
denial) without the full FastAPI stack.

Run: .venv/bin/python -m pytest tests/deploy/test_ipc.py
"""

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import valkyrie.ipc as ipc

TOKEN = "test-control-token-123"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/stats":
            self._json(200, {"dns_blocked_24h": 42, "firewall_blocked_24h": 7})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path.startswith("/api/control/"):
            if self.headers.get("x-valkyrie-token") != TOKEN:
                self._json(403, {"error": "forbidden"})
                return
            self._json(200, {"ok": True, "action": self.path.rsplit("/", 1)[-1]})
        else:
            self._json(404, {"error": "not found"})


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield port
    httpd.shutdown()


def test_ping_and_stats(server):
    client = ipc.ServiceClient(port=server, timeout=2.0)
    assert client.ping() is True
    stats = client.stats()
    assert stats["dns_blocked_24h"] == 42


def test_unreachable_service_raises():
    # Nothing listening on this port.
    client = ipc.ServiceClient(port=59999, timeout=0.5)
    assert client.ping() is False
    with pytest.raises(ipc.ServiceUnavailable):
        client.stats()


def test_control_requires_token(server, monkeypatch, tmp_path):
    # No token file -> ControlDenied before any request goes out.
    monkeypatch.setattr(ipc, "CONTROL_TOKEN_FILE", tmp_path / "missing.txt")
    client = ipc.ServiceClient(port=server, timeout=2.0)
    with pytest.raises(ipc.ControlDenied):
        client.stop()


def test_control_with_valid_token(server, monkeypatch, tmp_path):
    tok = tmp_path / "control_token.txt"
    tok.write_text(TOKEN, encoding="utf-8")
    monkeypatch.setattr(ipc, "CONTROL_TOKEN_FILE", tok)
    client = ipc.ServiceClient(port=server, timeout=2.0)
    resp = client.stop()
    assert resp["ok"] is True
    assert resp["action"] == "stop"


def test_control_wrong_token_denied(server, monkeypatch, tmp_path):
    tok = tmp_path / "control_token.txt"
    tok.write_text("wrong-token", encoding="utf-8")
    monkeypatch.setattr(ipc, "CONTROL_TOKEN_FILE", tok)
    client = ipc.ServiceClient(port=server, timeout=2.0)
    with pytest.raises(ipc.ControlDenied):
        client.restart()
