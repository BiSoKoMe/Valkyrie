#!/usr/bin/env python3
"""Valkyrie build orchestrator.

One command to go from source to ``ValkyrieSetup.exe``:

    python packaging/build.py --all          # freeze exes + build installer
    python packaging/build.py --freeze        # PyInstaller only
    python packaging/build.py --installer      # Inno Setup only (needs dist/)
    python packaging/build.py --check          # validate the build environment

The heavy steps (PyInstaller, Inno Setup ``iscc``) only run on Windows with the
toolchain installed; ``--check`` runs anywhere and reports exactly what is
missing. This keeps the build reproducible and the failure modes legible instead
of a wall of tool output.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC = REPO_ROOT / "packaging" / "pyinstaller" / "valkyrie.spec"
ISS = REPO_ROOT / "packaging" / "inno" / "Valkyrie.iss"
DIST = REPO_ROOT / "dist" / "Valkyrie"


def _version() -> str:
    sys.path.insert(0, str(REPO_ROOT))
    from valkyrie import __version__
    return __version__


def check() -> int:
    ok = True

    def report(name: str, present: bool, hint: str = "") -> None:
        nonlocal ok
        mark = "OK " if present else "MISSING"
        print(f"  [{mark}] {name}{('  -> ' + hint) if (not present and hint) else ''}")
        ok = ok and present

    print(f"Valkyrie build environment (version {_version()})")
    report("Windows host", os.name == "nt",
           "PyInstaller/Inno produce Windows artifacts; run on Windows to build")
    report("PyInstaller", shutil.which("pyinstaller") is not None,
           "pip install pyinstaller")
    report("Inno Setup (iscc)", shutil.which("iscc") is not None,
           "install Inno Setup 6 and add iscc to PATH")
    report("spec file", SPEC.exists())
    report("installer script", ISS.exists())
    try:
        import PyInstaller  # noqa: F401
        report("PyInstaller importable", True)
    except Exception:
        report("PyInstaller importable", False, "pip install pyinstaller")
    print()
    print("environment OK" if ok else "environment incomplete (see MISSING above)")
    return 0 if ok else 1


def freeze() -> int:
    if not SPEC.exists():
        print(f"spec not found: {SPEC}", file=sys.stderr)
        return 1
    cmd = [sys.executable, "-m", "PyInstaller", str(SPEC), "--noconfirm",
           "--distpath", str(REPO_ROOT / "dist"),
           "--workpath", str(REPO_ROOT / "build")]
    print("running:", " ".join(cmd))
    return subprocess.run(cmd, cwd=REPO_ROOT).returncode


def installer() -> int:
    if not DIST.exists():
        print(f"frozen build not found at {DIST}; run --freeze first", file=sys.stderr)
        return 1
    iscc = shutil.which("iscc")
    if not iscc:
        print("iscc (Inno Setup compiler) not on PATH", file=sys.stderr)
        return 1
    cmd = [iscc, f"/DAppVersion={_version()}", str(ISS)]
    print("running:", " ".join(cmd))
    return subprocess.run(cmd, cwd=REPO_ROOT).returncode


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Build Valkyrie for Windows.")
    p.add_argument("--check", action="store_true", help="validate build environment")
    p.add_argument("--freeze", action="store_true", help="run PyInstaller")
    p.add_argument("--installer", action="store_true", help="run Inno Setup")
    p.add_argument("--all", action="store_true", help="freeze then build installer")
    args = p.parse_args(argv)

    if args.check or not any((args.freeze, args.installer, args.all)):
        return check()
    rc = 0
    if args.freeze or args.all:
        rc = freeze()
        if rc != 0:
            return rc
    if args.installer or args.all:
        rc = installer()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
