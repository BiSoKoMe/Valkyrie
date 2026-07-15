"""Shared bootstrap helpers for the four Valkyrie executables.

Nothing engine-heavy is imported here so that even the CLI (which should start in
milliseconds) can use it cheaply.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def is_windows() -> bool:
    return os.name == "nt"


def is_frozen() -> bool:
    """Running inside a PyInstaller/Nuitka bundle."""
    return bool(getattr(sys, "frozen", False))


def app_version() -> str:
    from .. import __version__
    return __version__


def resource_path(*parts: str) -> Path:
    """Resolve a bundled read-only resource (icon, html, default config).

    Callers pass paths **relative to the ``valkyrie`` package** (e.g.
    ``resource_path("web", "app", "index.html")``).

    In a source checkout that is simply the package directory. In a frozen build
    PyInstaller unpacks data files under ``sys._MEIPASS`` at the *destination*
    path the spec gave them — and this project ships package resources under
    ``valkyrie/…`` (spec ``datas`` dst ``"valkyrie/web/app"`` etc.), so the file
    lives at ``_MEIPASS/valkyrie/web/app/index.html``, **not**
    ``_MEIPASS/web/app/index.html``. Resolving only the latter is why the frozen
    app reported ``spa=MISSING`` and could not draw its window. We therefore try
    the ``valkyrie/``-prefixed location first and fall back to the bundle root,
    returning whichever exists (or the primary candidate if neither does, so the
    return is always a usable Path).
    """
    if is_frozen():
        meipass = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidates = [meipass / "valkyrie", meipass]
    else:
        candidates = [Path(__file__).resolve().parent.parent]  # the ``valkyrie`` package
    for base in candidates:
        candidate = base.joinpath(*parts)
        if candidate.exists():
            return candidate
    return candidates[0].joinpath(*parts)


def print_banner(stream=None) -> None:
    stream = stream or sys.stderr
    from ..platform_paths import get_layout
    layout = get_layout()
    stream.write(
        f"Valkyrie {app_version()}  [{layout.mode}]\n"
        f"  data: {layout.data_dir}\n"
    )
