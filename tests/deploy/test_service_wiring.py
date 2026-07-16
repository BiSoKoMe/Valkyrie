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


def test_safe_mode_disables_network_subsystems(monkeypatch):
    monkeypatch.setenv("VALKYRIE_SAFE_MODE", "1")
    argv = service._engine_argv()
    for flag in ("--no-dns", "--no-firewall", "--no-unbound"):
        assert flag in argv
    monkeypatch.delenv("VALKYRIE_SAFE_MODE", raising=False)
    assert "--no-dns" not in service._engine_argv()


def test_run_engine_injects_and_restores_argv(monkeypatch):
    captured = {}

    def fake_main():
        captured["argv"] = list(sys.argv)

    import valkyrie.engine_main as engine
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


def test_service_binpath_has_no_run_arg():
    # The SCM launches the binary with no args; appending "run" would break the
    # dispatcher path (error 1053). From source it launches the module.
    bp = service._service_binpath()
    assert "valkyrie.apps.service" in bp
    assert not bp.rstrip().endswith("run")


def test_main_routes_control_actions(monkeypatch):
    calls = []
    monkeypatch.setattr(service, "control", lambda action: calls.append(action) or 0)
    assert service.main(["install"]) == 0
    assert service.main(["start"]) == 0
    assert calls == ["install", "start"]


def test_main_run_invokes_engine(monkeypatch):
    ran = []
    monkeypatch.setattr(service, "run_engine", lambda *a, **k: ran.append(True) or 0)
    assert service.main(["run"]) == 0
    assert ran == [True]


def test_main_unknown_arg_is_error(monkeypatch, capsys):
    rc = service.main(["bogus"])
    assert rc == 2
    assert "unknown argument" in capsys.readouterr().err.lower()
