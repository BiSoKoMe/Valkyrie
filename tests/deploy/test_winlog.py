"""Tests for valkyrie.winlog — event logging with portable fallback.

Off Windows (and without pywin32) the module must still record events to the
file log and never raise.

Run: .venv/bin/python -m pytest tests/deploy/test_winlog.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from valkyrie import winlog


def test_logging_never_raises():
    winlog.info("info message")
    winlog.warning("warning message")
    winlog.error("error message")


def test_events_written_to_file_log(tmp_path, monkeypatch):
    # Point the file logger at a fresh dir and force a full re-init: clear both
    # the module cache and any handlers a previous test attached to the shared
    # "valkyrie.events" logger (which would otherwise still target the old dir).
    import logging
    import valkyrie.config as config
    monkeypatch.setattr(config, "LOG_DIR", tmp_path)
    monkeypatch.setattr(winlog, "_file_logger", None)
    shared = logging.getLogger("valkyrie.events")
    for h in list(shared.handlers):
        shared.removeHandler(h)

    winlog.info("hello-event-42")
    for h in winlog._get_file_logger().handlers:
        try:
            h.flush()
        except Exception:
            pass
    log = tmp_path / "valkyrie-events.log"
    assert log.exists()
    assert "hello-event-42" in log.read_text(encoding="utf-8")


def test_register_source_is_noop_off_windows():
    if sys.platform.startswith("win"):
        return
    assert winlog.register_source() is False


def test_win32_availability_is_cached(monkeypatch):
    monkeypatch.setattr(winlog, "_win32_ok", None)
    first = winlog._win32_available()
    assert winlog._win32_ok is first
    assert winlog._win32_available() is first
