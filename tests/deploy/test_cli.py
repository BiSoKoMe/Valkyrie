"""Tests for valkyrie.apps.cli — the command-line utility.

Exercises commands through main(argv) and asserts on exit codes + output.
Run: .venv/bin/python -m pytest tests/deploy/test_cli.py
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from valkyrie.apps import cli


def test_version_json(capsys):
    rc = cli.main(["version", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert "version" in data and "mode" in data


def test_scan_blocks_known_tracker(capsys):
    rc = cli.main(["scan", "doubleclick.net", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "block"
    assert rc == 2  # non-zero exit signals a block for scripts


def test_scan_allows_benign(capsys):
    rc = cli.main(["scan", "example.com", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "allow"
    assert rc == 0


def test_status_reports_unreachable_when_no_service(capsys):
    # No service running in the test environment.
    rc = cli.main(["status", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["api_reachable"] is False
    assert rc == 3


def test_update_check_no_channel(capsys):
    rc = cli.main(["update", "--check"])
    assert rc == 11  # channel not configured
    assert "no update channel" in capsys.readouterr().out.lower()


def test_quarantine_empty(capsys, monkeypatch, tmp_path):
    import valkyrie.config as config
    monkeypatch.setattr(config, "QUARANTINE_DIR", tmp_path / "q")
    rc = cli.main(["quarantine"])
    assert rc == 0
    assert "empty" in capsys.readouterr().out.lower()


def test_doctor_runs_and_reports(capsys):
    rc = cli.main(["doctor"])
    out = capsys.readouterr().out
    assert "Valkyrie doctor" in out
    # rc is the number of failed checks; must be a small int
    assert isinstance(rc, int) and rc >= 0


def test_no_command_prints_help(capsys):
    rc = cli.main([])
    assert rc == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_service_control_on_non_windows(capsys):
    if sys.platform.startswith("win"):
        pytest.skip("windows-specific negative test")
    rc = cli.main(["service", "start"])
    assert rc == 5
    assert "only available on windows" in capsys.readouterr().err.lower()


def test_diagnostics_json_has_paths(capsys):
    rc = cli.main(["diagnostics", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert "paths" in data and "data_dir" in data["paths"]
