"""``python -m valkyrie`` entry point.

The engine orchestration lives in :mod:`valkyrie.engine_main` — a normally-named
module — rather than here. PyInstaller cannot bundle a package submodule named
``__main__`` in a frozen build: it collides with the frozen bootloader's own
top-level ``__main__``, so the packaged service's ``from valkyrie import
__main__`` raised ``ImportError: cannot import name '__main__' from 'valkyrie'``
and the engine never started (protection stayed off with the UI still up).

This thin shim keeps ``python -m valkyrie`` working for source/dev runs while the
importable engine entry point is :func:`valkyrie.engine_main.main`, which the
service host and the frozen build both use.
"""

from .engine_main import main

if __name__ == "__main__":
    main()
