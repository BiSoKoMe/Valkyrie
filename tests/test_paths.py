#!/usr/bin/env python3
"""OS-appropriate directory resolution (ADR-0015).

Pins that a packaged install writes to standard per-OS locations while a source
checkout keeps the exact historical repo-tree layout (so dev + tests are
unchanged), and that env overrides always win.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def _p(s: str) -> str:
    return s.replace("\\", "/")


def main() -> int:
    from valkyrie.paths import resolve_dirs
    from valkyrie import config as c

    print("\n=== OS directory resolution ===\n")
    src = Path("/opt/valkyrie")

    print("[1] Source mode keeps the historical repo layout")
    s = resolve_dirs(system="Linux", frozen=False, src_base=src, environ={})
    _check("data == <repo>/data", s["data"] == src / "data")
    _check("logs live under data (historical)", s["logs"] == src / "data")
    _check("config == <repo> (rules at repo root)", s["config"] == src)

    print("\n[2] Installed Windows -> %PROGRAMDATA%\\Valkyrie")
    w = resolve_dirs(system="Windows", frozen=True, src_base=src,
                     environ={"PROGRAMDATA": r"C:\ProgramData"})
    _check("data", _p(str(w["data"])) == "C:/ProgramData/Valkyrie/data")
    _check("logs", _p(str(w["logs"])) == "C:/ProgramData/Valkyrie/logs")
    _check("config", _p(str(w["config"])) == "C:/ProgramData/Valkyrie/config")

    print("\n[3] Windows falls back when PROGRAMDATA is absent")
    w2 = resolve_dirs(system="Windows", frozen=True, src_base=src,
                      environ={"LOCALAPPDATA": r"C:\Users\me\AppData\Local"})
    _check("uses LOCALAPPDATA fallback",
           _p(str(w2["data"])) == "C:/Users/me/AppData/Local/Valkyrie/data")

    print("\n[4] Installed macOS -> Application Support")
    m = resolve_dirs(system="Darwin", frozen=True, src_base=src,
                     environ={"HOME": "/Users/x"})
    _check("data", m["data"] == Path("/Users/x/Library/Application Support/Valkyrie/data"))

    print("\n[5] Installed Linux -> XDG data home")
    l1 = resolve_dirs(system="Linux", frozen=True, src_base=src, environ={"HOME": "/home/x"})
    _check("default ~/.local/share", l1["data"] == Path("/home/x/.local/share/valkyrie/data"))
    l2 = resolve_dirs(system="Linux", frozen=True, src_base=src,
                      environ={"XDG_DATA_HOME": "/data/xdg", "HOME": "/home/x"})
    _check("honors XDG_DATA_HOME", l2["data"] == Path("/data/xdg/valkyrie/data"))

    print("\n[6] Env overrides always win")
    o = resolve_dirs(system="Windows", frozen=True, src_base=src,
                     environ={"PROGRAMDATA": r"C:\PD", "VALKYRIE_DATA_DIR": "/tmp/vd",
                              "VALKYRIE_LOG_DIR": "/tmp/vl", "VALKYRIE_CONFIG_DIR": "/tmp/vc"})
    _check("VALKYRIE_DATA_DIR wins", o["data"] == Path("/tmp/vd"))
    _check("VALKYRIE_LOG_DIR wins", o["logs"] == Path("/tmp/vl"))
    _check("VALKYRIE_CONFIG_DIR wins", o["config"] == Path("/tmp/vc"))

    print("\n[7] config.py wires the resolved dirs")
    _check("DATA_DIR under a data folder", c.DATA_DIR.name == "data")
    _check("RULES_PATH is valkyrie_rules.yaml",
           c.RULES_PATH.name == "valkyrie_rules.yaml")
    _check("LOG_PATH is valkyrie.log", c.LOG_PATH.name == "valkyrie.log")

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
