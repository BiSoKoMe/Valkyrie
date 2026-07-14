"""Tests for valkyrie.apps.service — host wiring (no engine actually started).

We verify the service's configuration surface: the engine is invoked headless
and loopback-bound, argv injection is reversible, and SCM control refuses to run
off Windows. run_engine is patched so the real engine never starts.

Run: .venv/bin/python -m pytest tests/deploy/test_service_wiring.py
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from valkyrie.apps import service


def test_engine_argv_is_headless_and_loopback():
    argv = service._engine_argv(web_port=8090)
    assert "--no-ui" in argv
    assert "--web" in argv
    i = argv.index("--web-host")
    assert argv[i + 1] == "127.0.0.1"
    j = argv.index("--web-port")
    assert argv[j + 1] == "8090"


def test_run_engine_injects_and_restores_argv(monkeypatch):
    captured = {}

    def fake_main():
        captured["argv"] = list(sys.argv)

    import valkyrie.__main__ as engine
    monkeypatch.setattr(engine, "main", fake_main)

    original = list(sys.argv)
    rc = service.run_engine(["--no-ui"])
    assert rc == 0
    assert captured["argv"][0] == "valkyrie-service"
    assert "--no-ui" in captured["argv"]
    # argv is restored after the call
    assert sys.argv == original


def test_control_refuses_off_windows(monkeypatch):
    monkeypatch.setattr(service, "is_windows", lambda: False)
    with pytest.raises(NotImplementedError):
        service.control("start")


def test_service_binpath_shape():
    bp = service._service_binpath()
    assert "valkyrie" in bp.lower()
    # from source it launches the module; frozen it would be the exe + "run"
    assert "run" in bp or bp.endswith('"')
