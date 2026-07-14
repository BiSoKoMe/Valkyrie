"""Tests for valkyrie.apps.updater_app — check flow + staging/rollback logic.

The signature verification itself is covered by tests/test_updater.py; here we
test the updater *application* layer: inert behaviour with no channel, and the
pure-filesystem stage/promote/rollback bookkeeping that guarantees crash-safe,
reversible updates.

Run: .venv/bin/python -m pytest tests/deploy/test_updater_app.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from valkyrie.apps import updater_app as up


def test_check_no_channel_is_inert():
    result = up.check("stable")
    assert result.configured is False
    assert result.available is False


def test_run_returns_channel_not_configured(capsys):
    rc = up.run(check_only=True, channel="stable")
    assert rc == 11
    assert "no update channel" in capsys.readouterr().out.lower()


def test_stage_promote_rollback(tmp_path):
    versions = tmp_path / "versions"
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "ValkyrieService.exe").write_text("v2", encoding="utf-8")

    # Seed an existing "current" v1 so rollback has a target.
    v1 = versions / "0.1.0"
    v1.mkdir(parents=True)
    (v1 / "ValkyrieService.exe").write_text("v1", encoding="utf-8")
    current = versions / "current"
    current.symlink_to(v1, target_is_directory=True)

    staged = up.stage_payload(versions, "0.2.0", payload)
    assert staged.staging_dir.exists()
    assert (staged.staging_dir / "ValkyrieService.exe").read_text() == "v2"

    previous = up.promote(staged, current)
    assert previous == v1.resolve()
    live = (versions / "0.2.0")
    assert live.exists()
    assert (live / "ValkyrieService.exe").read_text() == "v2"
    # staging directory was consumed by the promote (renamed to live)
    assert not staged.staging_dir.exists()

    # Simulate a failed health check -> rollback to v1.
    assert up.rollback(previous, current) is True
    resolved = current.resolve() if current.is_symlink() else Path(current.read_text())
    assert (resolved / "ValkyrieService.exe").read_text() == "v1"


def test_stage_is_idempotent(tmp_path):
    versions = tmp_path / "versions"
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "f.txt").write_text("a", encoding="utf-8")

    s1 = up.stage_payload(versions, "1.0.0", payload)
    assert (s1.staging_dir / "f.txt").read_text() == "a"

    # Re-stage with different content: previous staging is cleared first.
    (payload / "f.txt").write_text("b", encoding="utf-8")
    s2 = up.stage_payload(versions, "1.0.0", payload)
    assert (s2.staging_dir / "f.txt").read_text() == "b"


def test_rollback_without_previous_is_false(tmp_path):
    current = tmp_path / "current"
    assert up.rollback(Path(), current) is False
