"""Windows Event Log integration with a portable fallback.

A native Windows product logs operational events to the **Windows Event Log** so
they show up in Event Viewer under a Valkyrie source, exactly like Defender or
any system service. This module provides ``info``/``warning``/``error`` that:

  * write to the Windows Application event log via ``pywin32`` when running on
    Windows with pywin32 present (the packaged service), and
  * always also append to Valkyrie's own file log under
    ``ProgramData\\Valkyrie\\Logs`` (so a single, greppable record exists even
    without Event Viewer, and so the behaviour is identical and testable off
    Windows).

It never raises: logging must not be able to crash the engine.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from typing import Optional

EVENT_SOURCE = "Valkyrie"

# pywin32 event log constants mirrored so we don't hard-depend on the import.
_EVENTLOG_INFORMATION = 4  # EVENTLOG_INFORMATION_TYPE
_EVENTLOG_WARNING = 2      # EVENTLOG_WARNING_TYPE
_EVENTLOG_ERROR = 1        # EVENTLOG_ERROR_TYPE

_file_logger: Optional[logging.Logger] = None
_win32_ok: Optional[bool] = None


def _get_file_logger() -> logging.Logger:
    global _file_logger
    if _file_logger is not None:
        return _file_logger
    logger = logging.getLogger("valkyrie.events")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        try:
            from .config import LOG_DIR
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                LOG_DIR / "valkyrie-events.log",
                maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
            handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(message)s"))
            logger.addHandler(handler)
        except Exception:
            logger.addHandler(logging.NullHandler())
    _file_logger = logger
    return logger


def _win32_available() -> bool:
    global _win32_ok
    if _win32_ok is not None:
        return _win32_ok
    try:
        import win32evtlogutil  # noqa: F401
        import win32evtlog  # noqa: F401
        _win32_ok = True
    except Exception:
        _win32_ok = False
    return _win32_ok


def _report(event_type: int, event_id: int, message: str) -> None:
    if _win32_available():
        try:
            import win32evtlogutil
            win32evtlogutil.ReportEvent(
                EVENT_SOURCE, event_id, eventType=event_type, strings=[message])
        except Exception:
            pass  # fall through to file log only


def info(message: str, event_id: int = 1000) -> None:
    _get_file_logger().info(message)
    _report(_EVENTLOG_INFORMATION, event_id, message)


def warning(message: str, event_id: int = 2000) -> None:
    _get_file_logger().warning(message)
    _report(_EVENTLOG_WARNING, event_id, message)


def error(message: str, event_id: int = 3000) -> None:
    _get_file_logger().error(message)
    _report(_EVENTLOG_ERROR, event_id, message)


def register_source() -> bool:
    """Register the Valkyrie event source (needs elevation; the installer does
    this). Returns True on success or if already registered. No-op off Windows."""
    if not _win32_available():
        return False
    try:
        import win32evtlogutil
        win32evtlogutil.AddSourceToRegistry(EVENT_SOURCE, "Application")
        return True
    except Exception:
        return False


__all__ = ["info", "warning", "error", "register_source", "EVENT_SOURCE"]
