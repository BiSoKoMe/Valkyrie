#!/usr/bin/env python3
"""The engine must never let an optional subsystem abort startup.

The DNS sinkhole, the IP firewall and the local Unbound resolver are the three
subsystems CI disables via VALKYRIE_SAFE_MODE — which is exactly why a crash in
one of them slipped through to real machines: an unhandled exception there killed
the engine thread while the Windows service still reported RUNNING, so the
desktop app timed out on START ("Taking longer than expected") and never
connected. Each of these must degrade gracefully so the rest of the engine — and
crucially the loopback control API the UI needs — always comes up.

Run: python tests/test_bringup_resilience.py
"""

from __future__ import annotations

import inspect
import subprocess
import sys
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))

import valkyrie.engine_main as engine_main

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def main() -> int:
    src = inspect.getsource(engine_main.main)

    # A busy DNS port raises OSError (WinError 10048), not PermissionError; the
    # catch must be OSError so a port conflict degrades instead of crashing.
    _check("DNS bind failure is caught as OSError",
           "except OSError as exc:" in src)
    _check("no narrow PermissionError-only catch remains",
           "except PermissionError:" not in src)

    # Firewall, Unbound and DNS bringup each route failures through
    # _bringup_warn instead of propagating and aborting the engine.
    _check("optional subsystems routed through _bringup_warn (>=3)",
           src.count("_bringup_warn(console,") >= 3)

    # Logging a bringup failure must itself be crash-proof — even with a broken
    # console or none at all — or it would defeat its own purpose.
    class BadConsole:
        def print(self, *_a, **_k):
            raise RuntimeError("console is broken too")

    warn_ok = True
    try:
        engine_main._bringup_warn(BadConsole(), "firewall", OSError("boom"))
        engine_main._bringup_warn(None, "dns_interceptor", ValueError("x"))
    except Exception as exc:  # noqa: BLE001
        warn_ok = False
        print(f"      _bringup_warn raised: {exc!r}")
    _check("_bringup_warn never raises", warn_ok)

    # A Windows service runs windowless: sys.stdout/err are None. Importing the
    # engine and printing through rich must not crash — regression for
    # "AttributeError: 'NoneType' object has no attribute 'encoding'" at
    # engine_main import, which left the packaged engine dead.
    code = (
        "import sys; sys.stdout = None; sys.stderr = None\n"
        "import valkyrie.engine_main\n"
        "from rich.console import Console\n"
        "Console().print('quiet')\n"
        "sys.__stdout__.write('IMPORT_OK')\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True,
                       text=True, cwd=str(_REPO))
    ok = r.returncode == 0 and "IMPORT_OK" in (r.stdout or "")
    if not ok:
        print("      stdout=None import failed:\n" + (r.stderr or "").strip()[-600:])
    _check("engine imports + prints with no console (sys.stdout is None)", ok)

    print("\n" + "=" * 48)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
