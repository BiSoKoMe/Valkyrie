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

    Works both from a source checkout and a frozen build. PyInstaller unpacks
    data files under ``sys._MEIPASS``; a one-dir build keeps them next to the
    executable.
    """
    if is_frozen():
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    else:
        base = Path(__file__).resolve().parent.parent  # the ``valkyrie`` package
    return base.joinpath(*parts)


def print_banner(stream=None) -> None:
    stream = stream or sys.stderr
    from ..platform_paths import get_layout
    layout = get_layout()
    stream.write(
        f"Valkyrie {app_version()}  [{layout.mode}]\n"
        f"  data: {layout.data_dir}\n"
    )
