"""ValkyrieCLI.exe — the ``valkyrie`` command-line utility.

A thin, fast administration tool. It contains no engine: read-only status comes
from the running service over IPC (falling back to local state when the service
is down), and control actions are delegated to the Windows Service Control
Manager or the service's token-gated control API.

    valkyrie status                 health of service + engine
    valkyrie version                version / build / deployment mode
    valkyrie doctor                 environment & health checks (exit!=0 on problems)
    valkyrie diagnostics [--json]   full diagnostic dump for support
    valkyrie logs [--tail N]        recent service log lines
    valkyrie scan <domain>          offline reputation scan of a domain
    valkyrie quarantine [list]      list quarantined items
    valkyrie update [--check]       check for / apply a signed update
    valkyrie service <action>       start|stop|restart|status|install|uninstall

Every command returns a process exit code (0 = success) so it composes in
scripts and CI. ``main(argv)`` is importable for tests.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from .. import __version__
from ._common import is_windows

PROG = "valkyrie"


# ---------------------------------------------------------------------------
# small output helpers (no rich dependency required for the CLI to function)
# ---------------------------------------------------------------------------

def _out(msg: str = "") -> None:
    print(msg)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _kv(label: str, value: object, width: int = 18) -> None:
    _out(f"  {label:<{width}} {value}")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_version(args: argparse.Namespace) -> int:
    from ..platform_paths import get_layout
    layout = get_layout()
    if getattr(args, "json", False):
        _out(json.dumps({
            "version": __version__,
            "mode": layout.mode,
            "python": sys.version.split()[0],
            "platform": sys.platform,
        }, indent=2))
        return 0
    _out(f"Valkyrie {__version__}")
    _kv("deployment mode", layout.mode)
    _kv("python", sys.version.split()[0])
    _kv("platform", sys.platform)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from ..ipc import ServiceClient, ServiceUnavailable
    from ..service_manager import get_service_status

    svc_state = get_service_status()  # SCM view (Windows) or "not installed"
    client = ServiceClient()
    live = None
    try:
        live = client.stats()
        reachable = True
    except ServiceUnavailable:
        reachable = False

    if getattr(args, "json", False):
        _out(json.dumps({
            "service_state": svc_state,
            "api_reachable": reachable,
            "stats": live,
        }, indent=2, default=str))
        return 0 if reachable else 3

    _out("Valkyrie status")
    _kv("service (SCM)", svc_state)
    _kv("engine API", "reachable" if reachable else "not reachable")
    if reachable and isinstance(live, dict):
        _kv("dns blocked (24h)", live.get("dns_blocked_24h", live.get("dns_blocked", "?")))
        _kv("firewall blocked", live.get("firewall_blocked_24h", live.get("firewall_blocked", "?")))
        return 0
    if not reachable:
        _err("  (the engine is not answering — is ValkyrieService running?)")
        return 3
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Run environment checks. Exit code = number of failed checks (capped)."""
    from ..platform_paths import get_layout
    from ..ipc import ServiceClient, ServiceUnavailable

    layout = get_layout()
    checks: list[tuple[str, bool, str]] = []

    # 1. mutable directories writable
    for name, path in (
        ("data dir", layout.data_dir),
        ("log dir", layout.log_dir),
        ("quarantine dir", layout.quarantine_dir),
    ):
        ok, detail = _writable(path)
        checks.append((f"{name} writable", ok, detail))

    # 2. install tree present (frozen/installed only — dev checkout is fine)
    if layout.mode == "installed":
        exists = layout.install_dir.exists()
        checks.append(("install dir present", exists, str(layout.install_dir)))

    # 3. core dependencies importable
    for mod in ("psutil", "yaml", "dns"):
        ok = _importable(mod)
        checks.append((f"dependency: {mod}", ok, "import ok" if ok else "MISSING"))

    # 4. service reachable (informational — not a hard failure off Windows)
    try:
        ServiceClient().stats()
        checks.append(("engine API reachable", True, "ok"))
    except ServiceUnavailable:
        checks.append(("engine API reachable", False, "service not running"))

    failed = 0
    _out("Valkyrie doctor")
    for name, ok, detail in checks:
        mark = "OK " if ok else "FAIL"
        _out(f"  [{mark}] {name:<26} {detail}")
        if not ok:
            failed += 1

    _out("")
    if failed == 0:
        _out("All checks passed.")
    else:
        _err(f"{failed} check(s) failed.")
    return min(failed, 120)


def cmd_diagnostics(args: argparse.Namespace) -> int:
    from ..platform_paths import get_layout
    from ..ipc import ServiceClient, ServiceUnavailable
    from ..service_manager import get_service_status

    layout = get_layout()
    try:
        stats = ServiceClient().stats()
        api = True
    except ServiceUnavailable:
        stats, api = None, False

    bundle = {
        "version": __version__,
        "deployment_mode": layout.mode,
        "python": sys.version,
        "platform": sys.platform,
        "paths": {
            "install_dir": str(layout.install_dir),
            "data_dir": str(layout.data_dir),
            "log_dir": str(layout.log_dir),
            "config_dir": str(layout.config_dir),
            "quarantine_dir": str(layout.quarantine_dir),
            "threatintel_dir": str(layout.threatintel_dir),
            "user_data_dir": str(layout.user_data_dir),
        },
        "service_state": get_service_status(),
        "api_reachable": api,
        "stats": stats,
    }
    if getattr(args, "json", False):
        _out(json.dumps(bundle, indent=2, default=str))
        return 0
    _out("Valkyrie diagnostics")
    _kv("version", bundle["version"])
    _kv("mode", bundle["deployment_mode"])
    _kv("service state", bundle["service_state"])
    _kv("api reachable", bundle["api_reachable"])
    _out("  paths:")
    for k, v in bundle["paths"].items():
        _kv(k, v, width=18)
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    from ..config import LOG_PATH
    tail = max(1, int(args.tail))
    if not LOG_PATH.exists():
        _err(f"no log file at {LOG_PATH}")
        return 1
    try:
        lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        _err(f"cannot read log: {exc}")
        return 1
    for line in lines[-tail:]:
        _out(line)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    from ..site_scanner import SiteScanner
    scanner = SiteScanner()
    result = scanner.analyze(args.domain, process=args.process or "")
    if getattr(args, "json", False):
        _out(json.dumps({
            "domain": args.domain,
            "decision": result.decision,
            "confidence": round(result.confidence, 3),
            "category": result.category,
            "reasons": result.reasons,
        }, indent=2))
    else:
        _out(f"scan: {args.domain}")
        _kv("decision", result.decision)
        _kv("confidence", f"{result.confidence:.2f}")
        _kv("category", result.category)
        if result.reasons:
            _out("  reasons:")
            for r in result.reasons:
                _out(f"    - {r}")
    # non-zero exit for block so scripts can branch on it
    return 2 if result.decision == "block" else 0


def cmd_quarantine(args: argparse.Namespace) -> int:
    from ..config import QUARANTINE_DIR
    if args.action in (None, "list"):
        if not QUARANTINE_DIR.exists():
            _out("quarantine is empty")
            return 0
        items = sorted(p for p in QUARANTINE_DIR.iterdir() if p.is_file())
        if not items:
            _out("quarantine is empty")
            return 0
        _out(f"quarantined items ({len(items)}):")
        for p in items:
            _kv(p.name, f"{p.stat().st_size} bytes")
        return 0
    _err(f"unknown quarantine action: {args.action}")
    return 1


def cmd_update(args: argparse.Namespace) -> int:
    from . import updater_app
    return updater_app.run(check_only=bool(args.check), channel=args.channel)


def cmd_ui_selfcheck(args: argparse.Namespace) -> int:
    """Validate that the desktop UI can start its native window.

    Runs the UI's own self-check from the *console* CLI so its diagnosis is
    visible and its exit code reliable (ValkyrieUI.exe is a windowed binary with
    no console, so it cannot report this itself). The CLI and UI share one frozen
    runtime, so this validates the exact bundle the UI would use. Used by the
    packaging smoke test to fail the build if the window could not start.
    """
    from .ui import selfcheck
    return selfcheck()


def cmd_service(args: argparse.Namespace) -> int:
    if not is_windows() and args.action in ("start", "stop", "restart", "install", "uninstall"):
        _err("service control is only available on Windows.")
        return 5
    from .. import service_manager
    action = args.action

    if action == "status":
        _out(service_manager.get_service_status())
        return 0

    # For control actions, prefer the token-gated API for stop/restart (works
    # without elevation once the service is up); install/uninstall shell out to
    # the Windows service wrapper which requires elevation.
    if action in ("stop", "restart"):
        from ..ipc import ServiceClient, ServiceUnavailable, ControlDenied
        try:
            client = ServiceClient()
            resp = client.restart() if action == "restart" else client.stop()
            _out(json.dumps(resp) if resp else f"{action} requested")
            return 0
        except ControlDenied as exc:
            _err(str(exc))
            return 6
        except ServiceUnavailable as exc:
            _err(str(exc))
            return 3

    # start / install / uninstall -> delegate to the service module.
    from .service import control as service_control
    try:
        return service_control(action)
    except NotImplementedError as exc:
        _err(str(exc))
        return 7


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _writable(path) -> tuple[bool, str]:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".valkyrie_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True, str(path)
    except OSError as exc:
        return False, f"{path} ({exc})"


def _importable(mod: str) -> bool:
    try:
        __import__(mod)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Valkyrie security platform — command line utility.",
    )
    parser.add_argument("--version", action="version",
                        version=f"Valkyrie {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("status", help="show service + engine status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("version", help="show version and deployment mode")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_version)

    p = sub.add_parser("doctor", help="run environment health checks")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("diagnostics", help="dump a full diagnostic bundle")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diagnostics)

    p = sub.add_parser("logs", help="print recent service log lines")
    p.add_argument("--tail", type=int, default=50, help="number of lines (default 50)")
    p.set_defaults(func=cmd_logs)

    p = sub.add_parser("scan", help="offline reputation scan of a domain")
    p.add_argument("domain")
    p.add_argument("--process", default="", help="originating process name")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("quarantine", help="list quarantined items")
    p.add_argument("action", nargs="?", choices=["list"], default="list")
    p.set_defaults(func=cmd_quarantine)

    p = sub.add_parser("update", help="check for / apply a signed update")
    p.add_argument("--check", action="store_true", help="check only, do not apply")
    p.add_argument("--channel", default="stable", help="update channel")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("service", help="control the Windows service")
    p.add_argument("action",
                   choices=["start", "stop", "restart", "status",
                            "install", "uninstall"])
    p.set_defaults(func=cmd_service)

    p = sub.add_parser("ui-selfcheck",
                       help="verify the desktop UI can start its native window")
    p.set_defaults(func=cmd_ui_selfcheck)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        _err("interrupted")
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
