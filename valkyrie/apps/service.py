"""ValkyrieService.exe — the Windows service that hosts the security engine.

This is the *only* process that runs the engine (DNS interception, firewall,
behavioural detection, intelligence, scanning, policy, telemetry, self-heal,
fleet agent, and the loopback control API the UI/CLI talk to). It contains no
desktop UI.

Design (see ADR-0001):

  * On Windows, when ``pywin32`` is available, we run as a real service under the
    Service Control Manager via ``win32serviceutil``. The SCM handles
    boot-start, restart-on-crash (configured by the installer with ``sc
    failure``), and pre-login startup.
  * Everywhere else — and when launched with ``run`` / ``--console`` for
    debugging — we run the engine in the foreground so developers can exercise
    the exact same code path off a service host.

Crucially, this module does **not** reimplement the engine. It reuses the
existing, working orchestration in :func:`valkyrie.__main__.main` by invoking it
with service-appropriate defaults (headless, dashboard bound to loopback). That
honours the "do not rewrite working systems" constraint: the service is a host,
not a rewrite.
"""

from __future__ import annotations

import subprocess
import sys
import threading
from typing import Optional, Sequence

from ..config import SERVICE_NAME, SERVICE_DISPLAY_NAME, WEB_PORT
from ._common import is_frozen, is_windows

# Loopback bind for the control API when running as the service: the UI/CLI
# connect to 127.0.0.1 only, so the engine must not expose the dashboard on a
# routable interface in the installed product.
_SERVICE_WEB_HOST = "127.0.0.1"


def _engine_argv(web_port: int = WEB_PORT) -> list[str]:
    """Flags the engine runs with when hosted by the service.

    Headless (no terminal UI), dashboard/control API on loopback. Everything
    else keeps the engine's own safe defaults.
    """
    return [
        "--no-ui",
        "--web",
        "--web-host", _SERVICE_WEB_HOST,
        "--web-port", str(web_port),
    ]


def run_engine(argv: Optional[Sequence[str]] = None) -> int:
    """Run the existing engine orchestration in-process.

    Reuses ``valkyrie.__main__.main`` verbatim by handing it a service-shaped
    ``sys.argv`` — no engine logic is duplicated here.
    """
    from .. import __main__ as engine

    injected = list(argv) if argv is not None else _engine_argv()
    saved = sys.argv
    sys.argv = ["valkyrie-service", *injected]
    try:
        engine.main()
        return 0
    finally:
        sys.argv = saved


# ---------------------------------------------------------------------------
# Windows service framework wrapper (pywin32) — optional import
# ---------------------------------------------------------------------------

def _load_win32_service():
    """Return the pywin32 service base class, or None if unavailable."""
    try:
        import servicemanager  # noqa: F401
        import win32event
        import win32service
        import win32serviceutil
    except Exception:
        return None

    class ValkyrieWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = (
            "Valkyrie endpoint protection engine: DNS/firewall filtering, "
            "behavioural and intelligence-based threat detection, and telemetry."
        )

        def __init__(self, args):
            super().__init__(args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._engine_thread: Optional[threading.Thread] = None

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            # Signal cooperative shutdown; the engine watches for this via its
            # own signal handling. As a floor, set the event so SvcDoRun returns.
            win32event.SetEvent(self._stop_event)

        def SvcDoRun(self):
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: starting")
            self._engine_thread = threading.Thread(
                target=run_engine, name="valkyrie-engine", daemon=True)
            self._engine_thread.start()
            win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: stopped")

    return ValkyrieWindowsService


# ---------------------------------------------------------------------------
# Service Control Manager helpers (used by the CLI and the installer)
# ---------------------------------------------------------------------------

def _sc(*args: str) -> int:
    """Run ``sc.exe <args>`` and return its exit code (Windows only)."""
    return subprocess.run(["sc", *args]).returncode


def _service_binpath() -> str:
    """The command the SCM should launch for the service.

    In a frozen build this is ``ValkyrieService.exe run``. From a source
    checkout it is ``python -m valkyrie.apps.service run`` (useful for local
    testing of registration logic).
    """
    if is_frozen():
        return f'"{sys.executable}" run'
    return f'"{sys.executable}" -m valkyrie.apps.service run'


def control(action: str) -> int:
    """Perform an SCM control action. Called by ``valkyrie service <action>``.

    ``install``/``uninstall`` are normally done by the installer, but are
    supported here for developer and repair workflows. All of these require an
    elevated (Administrator) context on Windows.
    """
    if not is_windows():
        raise NotImplementedError("service control is only available on Windows")

    if action == "start":
        return _sc("start", SERVICE_NAME)
    if action == "stop":
        return _sc("stop", SERVICE_NAME)
    if action == "install":
        rc = _sc("create", SERVICE_NAME,
                 f"binPath= {_service_binpath()}",
                 "start= auto",
                 f"DisplayName= {SERVICE_DISPLAY_NAME}")
        if rc == 0:
            # Restart on crash: 5s, 10s, then every 30s — SCM-native recovery.
            _sc("failure", SERVICE_NAME, "reset= 86400",
                "actions= restart/5000/restart/10000/restart/30000")
        return rc
    if action == "uninstall":
        _sc("stop", SERVICE_NAME)
        return _sc("delete", SERVICE_NAME)
    raise NotImplementedError(f"unknown service action: {action}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    """ValkyrieService.exe entry point.

    Usage:
      ValkyrieService.exe run        run the engine in the foreground (console)
      ValkyrieService.exe            run under the SCM (Windows service host)
      ValkyrieService.exe install|remove|start|stop   (pywin32 passthrough)
    """
    args = list(sys.argv[1:] if argv is None else argv)

    # Explicit foreground run — used by the SCM binPath and for debugging.
    if args and args[0] in ("run", "--console", "console"):
        return run_engine()

    if is_windows():
        svc_cls = _load_win32_service()
        if svc_cls is not None:
            import win32serviceutil
            if not args:
                # Launched by the SCM with no args: start the dispatcher.
                import servicemanager
                servicemanager.Initialize()
                servicemanager.PrepareToHostSingle(svc_cls)
                try:
                    servicemanager.StartServiceCtrlDispatcher()
                    return 0
                except Exception:
                    # Not actually started by the SCM (e.g. run from a shell) —
                    # fall through to a foreground run.
                    return run_engine()
            # install / remove / start / stop / update via pywin32.
            win32serviceutil.HandleCommandLine(svc_cls, argv=["valkyrie-service", *args])
            return 0

    # Non-Windows or no pywin32: foreground engine run.
    return run_engine()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
