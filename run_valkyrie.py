"""Frozen-build entry point for PyInstaller (produces Valkyrie.exe).

`valkyrie/__main__.py` uses package-relative imports, so PyInstaller cannot use
it directly as a script — it must import the package. This thin wrapper does
exactly that. For normal use, keep running `python -m valkyrie`; this file only
exists so the whole app (EDR layer included) can be packaged into a single
executable via valkyrie.spec.

One-app behaviour: a bare double-click of `Valkyrie.exe` (no command-line
arguments) launches the *complete* protection stack — DNS + firewall +
intelligence + application-trust + EDR + endpoint telemetry + the web dashboard
— by injecting `--all`. Launch it with any explicit argument and it behaves
exactly like `python -m valkyrie` with those arguments (full backward
compatibility, including early-exit commands like `--hunt list`).
"""

from __future__ import annotations

import multiprocessing
import sys


def _augment_argv(argv: list[str]) -> list[str]:
    """Return argv with ``--all`` injected for a bare (no-argument) launch.

    Pure function of its input so it is unit-testable. Only a truly empty
    argument list (just the program name) is augmented; the moment the user
    passes *any* flag they are in control and nothing is added.
    """
    if len(argv) <= 1:
        return list(argv) + ["--all"]
    return list(argv)


def _run() -> None:
    sys.argv = _augment_argv(sys.argv)
    from valkyrie.__main__ import main
    main()


if __name__ == "__main__":
    # Required for PyInstaller one-file builds on Windows: without it a frozen
    # process that ever spawns a child would re-run the whole program.
    multiprocessing.freeze_support()
    _run()
