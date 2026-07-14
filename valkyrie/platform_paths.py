"""OS-aware filesystem layout for Valkyrie.

This module is the single source of truth for *where things live* once Valkyrie
is packaged as a native Windows product. It replaces the old assumption in
``config.py`` that mutable data sits next to the code in the repository's
``data/`` directory — an assumption that is fine for a developer checkout but
wrong for an installed product, where the code lives under read-only
``C:\\Program Files\\Valkyrie`` and mutable state must live under
``C:\\ProgramData\\Valkyrie`` (shared/service) and ``%LOCALAPPDATA%\\Valkyrie``
(per-user UI settings).

Three deployment modes are detected automatically:

  * **installed**  — a packaged, frozen build (PyInstaller ``sys.frozen``) or an
    explicit ``VALKYRIE_HOME`` pointing at an install tree. Uses the native
    Windows ProgramData / LocalAppData locations.
  * **dev**        — a source checkout run with ``python -m valkyrie``. Keeps the
    historical repo-local ``data/`` directory so developer workflows and the
    existing test suite are unchanged.
  * **portable**   — ``VALKYRIE_PORTABLE=1``: everything (code + data) under one
    directory, for USB / air-gapped use.

Every path is overridable via environment variables so the four executables
(Service, UI, CLI, Updater) and the test suite can point at a scratch tree
without touching the real machine. Nothing here imports the heavy engine, so it
is safe to import from anywhere, including very early in process startup.

The design is cross-platform on purpose: on Linux/macOS it resolves to XDG-style
locations so the code (and its tests) run identically off-Windows during
development. The *product* is Windows; the *module* is portable.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

APP_NAME = "Valkyrie"

# Environment overrides — documented so ops/tests have one place to look.
ENV_HOME = "VALKYRIE_HOME"            # install root (Program Files\Valkyrie)
ENV_DATA = "VALKYRIE_DATA"            # shared mutable root (ProgramData\Valkyrie)
ENV_USER = "VALKYRIE_USER_DATA"       # per-user root (%LOCALAPPDATA%\Valkyrie)
ENV_PORTABLE = "VALKYRIE_PORTABLE"    # "1" -> single-tree portable mode
ENV_FORCE_MODE = "VALKYRIE_MODE"      # force "installed" | "dev" | "portable"


def _is_frozen() -> bool:
    """True when running inside a PyInstaller/Nuitka one-file or one-dir build."""
    return bool(getattr(sys, "frozen", False))


def _frozen_install_root() -> Path:
    """Install root of a frozen build.

    PyInstaller sets ``sys.executable`` to the extracted launcher
    (``ValkyrieService.exe`` etc.), which lives directly in the install root.
    """
    return Path(sys.executable).resolve().parent


def _repo_root() -> Path:
    """Repository root for a source checkout (parent of the ``valkyrie`` pkg)."""
    return Path(__file__).resolve().parent.parent


def detect_mode() -> str:
    """Return "installed", "dev", or "portable"."""
    forced = os.environ.get(ENV_FORCE_MODE, "").strip().lower()
    if forced in ("installed", "dev", "portable"):
        return forced
    if os.environ.get(ENV_PORTABLE, "").strip() in ("1", "true", "yes"):
        return "portable"
    if _is_frozen() or os.environ.get(ENV_HOME):
        return "installed"
    return "dev"


def _windows_programdata() -> Path:
    base = os.environ.get("ProgramData") or r"C:\ProgramData"
    return Path(base) / APP_NAME


def _windows_localappdata() -> Path:
    base = os.environ.get("LOCALAPPDATA") or (
        os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "Local")
    )
    return Path(base) / APP_NAME


def _xdg_data_home() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / APP_NAME.lower()


def _xdg_state_home() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(base) / APP_NAME.lower()


@dataclass(frozen=True)
class Layout:
    """Resolved, absolute directories for one deployment mode.

    ``install_dir`` is treated as read-only (code, signed binaries, resources).
    Everything else is mutable and must never live under ``install_dir`` in an
    installed deployment.
    """

    mode: str
    install_dir: Path      # Program Files\Valkyrie  (read-only code/resources)
    data_dir: Path         # ProgramData\Valkyrie    (shared mutable root)
    config_dir: Path       # ProgramData\Valkyrie\config
    log_dir: Path          # ProgramData\Valkyrie\Logs
    cache_dir: Path        # ProgramData\Valkyrie\cache
    quarantine_dir: Path   # ProgramData\Valkyrie\Quarantine
    threatintel_dir: Path  # ProgramData\Valkyrie\ThreatIntel
    user_data_dir: Path    # %LOCALAPPDATA%\Valkyrie  (per-user UI settings)

    def all_mutable(self) -> tuple[Path, ...]:
        return (
            self.data_dir, self.config_dir, self.log_dir, self.cache_dir,
            self.quarantine_dir, self.threatintel_dir, self.user_data_dir,
        )

    def ensure(self) -> "Layout":
        """Create every mutable directory (idempotent). Never touches
        ``install_dir`` — that is owned by the installer, not the runtime."""
        for d in self.all_mutable():
            try:
                d.mkdir(parents=True, exist_ok=True)
            except OSError:
                # A locked-down service account may lack rights to one subtree;
                # fail soft here and let the component that actually needs the
                # directory raise a precise error at use time.
                pass
        return self


def _installed_layout() -> Layout:
    install_dir = (
        Path(os.environ[ENV_HOME]).resolve()
        if os.environ.get(ENV_HOME)
        else (_frozen_install_root() if _is_frozen()
              else Path(r"C:\Program Files\Valkyrie"))
    )
    if os.name == "nt":
        data_dir = Path(os.environ.get(ENV_DATA) or _windows_programdata())
        user_dir = Path(os.environ.get(ENV_USER) or _windows_localappdata())
    else:
        # Off-Windows installed mode (e.g. CI packaging smoke tests): XDG.
        data_dir = Path(os.environ.get(ENV_DATA) or _xdg_data_home())
        user_dir = Path(os.environ.get(ENV_USER) or _xdg_state_home())
    return _compose(install_dir, data_dir, user_dir, mode="installed")


def _portable_layout() -> Layout:
    root = (Path(os.environ[ENV_HOME]).resolve() if os.environ.get(ENV_HOME)
            else (_frozen_install_root() if _is_frozen() else _repo_root()))
    data_dir = Path(os.environ.get(ENV_DATA) or (root / "data"))
    user_dir = Path(os.environ.get(ENV_USER) or (root / "user"))
    return _compose(root, data_dir, user_dir, mode="portable")


def _dev_layout() -> Layout:
    root = _repo_root()
    # Historical location: repo/data. Preserved so existing tests and dev runs
    # behave exactly as before this module was introduced.
    data_dir = Path(os.environ.get(ENV_DATA) or (root / "data"))
    user_dir = Path(os.environ.get(ENV_USER) or (root / "data" / "user"))
    return _compose(root, data_dir, user_dir, mode="dev")


def _compose(install_dir: Path, data_dir: Path, user_dir: Path, *, mode: str) -> Layout:
    return Layout(
        mode=mode,
        install_dir=install_dir,
        data_dir=data_dir,
        config_dir=data_dir / "config",
        log_dir=data_dir / "Logs",
        cache_dir=data_dir / "cache",
        quarantine_dir=data_dir / "Quarantine",
        threatintel_dir=data_dir / "ThreatIntel",
        user_data_dir=user_dir,
    )


@lru_cache(maxsize=1)
def get_layout() -> Layout:
    """Resolve the active :class:`Layout` once per process (cached).

    Call :func:`reset_cache` in tests after mutating the environment.
    """
    mode = detect_mode()
    if mode == "installed":
        return _installed_layout()
    if mode == "portable":
        return _portable_layout()
    return _dev_layout()


def reset_cache() -> None:
    """Drop the cached layout (test-only helper)."""
    get_layout.cache_clear()


__all__ = [
    "APP_NAME", "Layout", "detect_mode", "get_layout", "reset_cache",
    "ENV_HOME", "ENV_DATA", "ENV_USER", "ENV_PORTABLE", "ENV_FORCE_MODE",
]
