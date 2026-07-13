"""Resolve Valkyrie's directories using standard, OS-appropriate locations.

A packaged install lives in a read-only location (e.g. ``C:\\Program Files\\Valkyrie``),
so writable state — the database, logs, learned intelligence, tokens, user rules —
must NOT live next to the executable. This module centralizes that decision:

  * **Installed (frozen exe):**
      - Windows: ``%PROGRAMDATA%\\Valkyrie`` (all-users, service-friendly) with
        ``data\\``, ``logs\\``, ``config\\`` beneath it.
      - macOS:   ``~/Library/Application Support/Valkyrie``.
      - Linux:   ``$XDG_DATA_HOME/valkyrie`` (or ``~/.local/share/valkyrie``).
      Read-only bundled assets (web UI, seed lists) are read from the PyInstaller
      bundle dir (``sys._MEIPASS``).

  * **From source (not frozen):** everything stays in the repository tree exactly
    as before — ``<repo>/data``, ``<repo>/valkyrie_rules.yaml`` — so the developer
    workflow and the test suite are completely unchanged.

Every location can be overridden with an environment variable
(``VALKYRIE_DATA_DIR`` / ``VALKYRIE_LOG_DIR`` / ``VALKYRIE_CONFIG_DIR``) for tests,
portable installs, or unusual deployments.

The resolution logic is a pure function (``resolve_dirs``) so the full
platform/frozen matrix is unit-testable on any OS.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "Valkyrie"


# ---------------------------------------------------------------------------
# Frozen / source detection
# ---------------------------------------------------------------------------

def is_frozen() -> bool:
    """True when running as a packaged (PyInstaller) executable."""
    return bool(getattr(sys, "frozen", False))


def source_base() -> Path:
    """The base directory: the repo root in source mode, the exe dir when frozen."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    # this file is <repo>/valkyrie/paths.py -> repo root is two parents up
    return Path(__file__).resolve().parent.parent


def bundle_dir() -> Path:
    """Directory of read-only bundled assets (web UI, seed data).

    Under PyInstaller these are unpacked to ``sys._MEIPASS``; from source they are
    in the repo tree.
    """
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", source_base()))
    return source_base()


# ---------------------------------------------------------------------------
# Pure resolver (testable)
# ---------------------------------------------------------------------------

def resolve_dirs(*, system: str, frozen: bool, src_base: Path,
                 environ: dict) -> dict[str, Path]:
    """Return {'data','logs','config'} base paths for the given context.

    Pure: no filesystem side effects, no reliance on the real OS — inject
    ``system`` ("Windows"/"Darwin"/"Linux"), ``frozen``, ``src_base`` and
    ``environ`` to exercise every branch in tests.

    Explicit env overrides always win. Otherwise: source mode keeps the historical
    repo-tree layout (data under <repo>/data, config == <repo>); installed mode
    uses the platform's standard per-application location.
    """
    # 1. Explicit overrides (highest precedence, any mode).
    ov_data = environ.get("VALKYRIE_DATA_DIR")
    ov_logs = environ.get("VALKYRIE_LOG_DIR")
    ov_conf = environ.get("VALKYRIE_CONFIG_DIR")

    if not frozen:
        # Source / development: preserve the exact historical layout.
        data = src_base / "data"
        logs = data                # logs have always lived under data/
        config = src_base          # RULES_PATH was <repo>/valkyrie_rules.yaml
    else:
        base = _installed_base(system, environ)
        data = base / "data"
        logs = base / "logs"
        config = base / "config"

    if ov_data:
        data = Path(ov_data)
    if ov_logs:
        logs = Path(ov_logs)
    if ov_conf:
        config = Path(ov_conf)
    return {"data": data, "logs": logs, "config": config}


def _installed_base(system: str, environ: dict) -> Path:
    """Per-application base directory for an installed build, by platform."""
    if system == "Windows":
        root = environ.get("PROGRAMDATA") or environ.get("ALLUSERSPROFILE") \
            or environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(root) / APP_NAME
    if system == "Darwin":
        return Path(environ.get("HOME", str(Path.home()))) \
            / "Library" / "Application Support" / APP_NAME
    # Linux / other: XDG data home.
    xdg = environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path(environ.get("HOME", str(Path.home()))) \
        / ".local" / "share"
    return base / APP_NAME.lower()


# ---------------------------------------------------------------------------
# Public accessors (resolve for the real OS + create the directory)
# ---------------------------------------------------------------------------

import platform as _platform


def _dirs() -> dict[str, Path]:
    return resolve_dirs(system=_platform.system(), frozen=is_frozen(),
                        src_base=source_base(), environ=os.environ)


def _ensure(p: Path) -> Path:
    try:
        p.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return p


def data_dir() -> Path:
    return _ensure(_dirs()["data"])


def log_dir() -> Path:
    return _ensure(_dirs()["logs"])


def config_dir() -> Path:
    return _ensure(_dirs()["config"])
