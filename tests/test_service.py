"""Standalone test for the Windows service status helpers.

Checks service_manager.py's status helpers (used by __main__ to decide whether
Valkyrie is running under the Service Control Manager). These are cross-platform
and require no admin; the in-process app never installs a service itself — the
daily flow auto-starts via the scheduled task registered by setup_task.ps1.

Usage:
    python test_service.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from valkyrie.service_manager import get_service_status, is_running_as_service


def test_status_helpers() -> bool:
    print("Testing service_manager helpers ...")
    status = get_service_status()
    print(f"  get_service_status() -> {status!r}")
    if status not in ("running", "stopped", "paused", "starting",
                       "stopping", "continuing", "pausing", "not installed"):
        print("  FAIL — unexpected status value")
        return False

    as_service = is_running_as_service()
    print(f"  is_running_as_service() -> {as_service!r}")
    if not isinstance(as_service, bool):
        print("  FAIL — not a bool")
        return False

    print("  PASS")
    return True


def main() -> None:
    ok = test_status_helpers()
    print("\n" + ("ALL TESTS PASSED" if ok else "SOME TESTS FAILED"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
