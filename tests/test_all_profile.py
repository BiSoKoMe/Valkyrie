#!/usr/bin/env python3
"""One-app full-stack profile — `--all` + frozen bare-launch (ADR-0016).

Verifies that `--all` expands to the concrete always-safe subsystems (web +
endpoint), honours explicit `--no-*`, never enables the invasive extras, and
that the frozen entry point injects `--all` only for a bare (no-argument) launch.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def _ns(**kw) -> argparse.Namespace:
    base = dict(all=False, web=False, endpoint=False, no_edr=False,
                no_firewall=False, tls=False, mac_rand=False, kill_telemetry=False,
                zero_log=False, no_dns_leak=False)
    base.update(kw)
    return argparse.Namespace(**base)


def main() -> int:
    from valkyrie.engine_main import _apply_all_profile, main as _main  # noqa: F401
    from run_valkyrie import _augment_argv

    print("\n=== one-app full-stack profile (--all) ===\n")

    print("[1] --all expands to web + endpoint")
    a = _ns(all=True)
    _apply_all_profile(a)
    _check("web enabled", a.web is True)
    _check("endpoint enabled", a.endpoint is True)

    print("\n[2] --all NEVER enables invasive extras")
    _check("TLS stays off", a.tls is False)
    _check("MAC randomization stays off", a.mac_rand is False)
    _check("telemetry-kill stays off", a.kill_telemetry is False)
    _check("zero-log stays off", a.zero_log is False)
    _check("forced no-leak DNS stays off", a.no_dns_leak is False)

    print("\n[3] No --all → no changes")
    b = _ns(all=False)
    _apply_all_profile(b)
    _check("web untouched", b.web is False)
    _check("endpoint untouched", b.endpoint is False)

    print("\n[4] --all honours explicit --no-*")
    c = _ns(all=True, no_edr=True)
    _apply_all_profile(c)
    _check("--no-edr → endpoint stays off (nothing to feed)", c.endpoint is False)
    _check("--no-edr → dashboard still on", c.web is True)
    d = _ns(all=True, no_firewall=True)
    _apply_all_profile(d)
    _check("--all --no-firewall keeps firewall disabled", d.no_firewall is True)

    print("\n[5] --all is idempotent")
    e = _ns(all=True)
    _apply_all_profile(e)
    _apply_all_profile(e)
    _check("double-apply → web+endpoint", e.web and e.endpoint)

    print("\n[6] Frozen entry point injects --all only on a bare launch")
    _check("bare argv gets --all", _augment_argv(["Valkyrie.exe"]) == ["Valkyrie.exe", "--all"])
    _check("empty argv gets --all", _augment_argv([]) == ["--all"])
    _check("argv with a flag is untouched",
           _augment_argv(["Valkyrie.exe", "--web"]) == ["Valkyrie.exe", "--web"])
    _check("early-exit command is untouched",
           _augment_argv(["Valkyrie.exe", "--hunt", "list"]) == ["Valkyrie.exe", "--hunt", "list"])
    _check("does not mutate the input list",
           (lambda src: (_augment_argv(src), src == ["Valkyrie.exe"])[1])(["Valkyrie.exe"]))

    print("\n[7] The REAL argparser accepts --all / --full")
    import subprocess
    root = str(Path(__file__).resolve().parent.parent)
    help_out = subprocess.run(
        [sys.executable, "-m", "valkyrie", "--help"],
        cwd=root, capture_output=True, text=True, timeout=60,
    ).stdout
    _check("real --help advertises --all", "--all" in help_out)
    _check("real --help advertises --full", "--full" in help_out)

    print("\n" + "=" * 48)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
