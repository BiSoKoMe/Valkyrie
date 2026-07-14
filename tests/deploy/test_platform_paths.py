"""Tests for valkyrie.platform_paths — the OS-aware filesystem layout.

Run: .venv/bin/python -m pytest tests/deploy/test_platform_paths.py
"""

import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import valkyrie.platform_paths as pp


@pytest.fixture(autouse=True)
def _reset():
    pp.reset_cache()
    yield
    pp.reset_cache()


def _clear_env(monkeypatch):
    for var in (pp.ENV_HOME, pp.ENV_DATA, pp.ENV_USER, pp.ENV_PORTABLE, pp.ENV_FORCE_MODE):
        monkeypatch.delenv(var, raising=False)


def test_dev_mode_is_default_in_checkout(monkeypatch):
    _clear_env(monkeypatch)
    monkeypatch.setattr(pp, "_is_frozen", lambda: False)
    assert pp.detect_mode() == "dev"
    layout = pp.get_layout()
    assert layout.mode == "dev"
    # dev keeps the historical repo-local data dir
    assert layout.data_dir.name == "data"


def test_installed_mode_uses_env_overrides(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv(pp.ENV_FORCE_MODE, "installed")
    monkeypatch.setenv(pp.ENV_HOME, str(tmp_path / "pf" / "Valkyrie"))
    monkeypatch.setenv(pp.ENV_DATA, str(tmp_path / "ProgramData" / "Valkyrie"))
    monkeypatch.setenv(pp.ENV_USER, str(tmp_path / "Local" / "Valkyrie"))
    pp.reset_cache()

    layout = pp.get_layout()
    assert layout.mode == "installed"
    assert layout.install_dir == tmp_path / "pf" / "Valkyrie"
    assert layout.data_dir == tmp_path / "ProgramData" / "Valkyrie"
    assert layout.log_dir == layout.data_dir / "Logs"
    assert layout.quarantine_dir == layout.data_dir / "Quarantine"
    assert layout.threatintel_dir == layout.data_dir / "ThreatIntel"
    assert layout.user_data_dir == tmp_path / "Local" / "Valkyrie"


def test_mutable_dirs_never_under_install_dir(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv(pp.ENV_FORCE_MODE, "installed")
    monkeypatch.setenv(pp.ENV_HOME, str(tmp_path / "pf" / "Valkyrie"))
    monkeypatch.setenv(pp.ENV_DATA, str(tmp_path / "ProgramData" / "Valkyrie"))
    monkeypatch.setenv(pp.ENV_USER, str(tmp_path / "Local" / "Valkyrie"))
    pp.reset_cache()

    layout = pp.get_layout()
    install = str(layout.install_dir)
    for d in layout.all_mutable():
        assert not str(d).startswith(install), f"{d} must not live under {install}"


def test_ensure_creates_mutable_but_not_install(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv(pp.ENV_FORCE_MODE, "installed")
    monkeypatch.setenv(pp.ENV_HOME, str(tmp_path / "pf" / "Valkyrie"))
    monkeypatch.setenv(pp.ENV_DATA, str(tmp_path / "pd" / "Valkyrie"))
    monkeypatch.setenv(pp.ENV_USER, str(tmp_path / "lo" / "Valkyrie"))
    pp.reset_cache()

    layout = pp.get_layout().ensure()
    assert layout.data_dir.exists()
    assert layout.log_dir.exists()
    assert layout.quarantine_dir.exists()
    # The runtime must never create the read-only install root.
    assert not layout.install_dir.exists()


def test_portable_mode(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv(pp.ENV_PORTABLE, "1")
    monkeypatch.setenv(pp.ENV_HOME, str(tmp_path / "stick" / "Valkyrie"))
    pp.reset_cache()
    layout = pp.get_layout()
    assert layout.mode == "portable"
    # portable keeps data under the single tree
    assert str(layout.data_dir).startswith(str(tmp_path / "stick" / "Valkyrie"))


def test_layout_is_cached(monkeypatch):
    _clear_env(monkeypatch)
    monkeypatch.setattr(pp, "_is_frozen", lambda: False)
    pp.reset_cache()
    a = pp.get_layout()
    b = pp.get_layout()
    assert a is b
