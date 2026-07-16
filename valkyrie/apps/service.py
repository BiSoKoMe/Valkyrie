"""ValkyrieService.exe — the Windows service that hosts the security engine.

This is the *only* process that runs the engine (DNS interception, firewall,
behavioural detection, intelligence, scanning, policy, telemetry, self-heal,
fleet agent, and the loopback control API the UI/CLI talk to). It contains no
desktop UI.

Design (see ADR-0017):

  * On Windows, when ``pywin32`` is available, we run as a real service under the
    Service Control Manager via ``win32serviceutil``. The SCM handles
    boot-start, restart-on-crash (configured by the installer with ``sc
    failure``), and pre-login startup.
  * Everywhere else — and when launched with ``run`` / ``--console`` for
    debugging — we run the engine in the foreground so developers can exercise
    the exact same code path off a service host.

Crucially, this module does **not** reimplement the engine. It reuses the
existing, working orchestration in :func:`valkyrie.engine_main.main` by invoking
it with service-appropriate defaults (headless, dashboard bound to loopback). That
honours the "do not rewrite working systems" constraint: the service is a host,
not a rewrite.
"""

from __future__ import annotations

import os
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

    ``VALKYRIE_SAFE_MODE=1`` additionally disables the subsystems that mutate the
    host's network stack (DNS redirection, IP firewall, local resolver). This is
    used by automated install validation on shared/CI machines so the packaged
    product can be proven to install, register, start, and respond **without**
    the engine reconfiguring the runner's networking. It has no effect on a
    normal installed deployment.
    """
    argv = [
        "--no-ui",
        "--web",
        "--web-host", _SERVICE_WEB_HOST,
        "--web-port", str(web_port),
    ]
    if os.environ.get("VALKYRIE_SAFE_MODE", "").strip() in ("1", "true", "yes"):
        argv += ["--no-dns", "--no-firewall", "--no-unbound"]
    return argv


def run_engine(argv: Optional[Sequence[str]] = None) -> int:
    """Run the existing engine orchestration in-process.

    Reuses ``valkyrie.engine_main.main`` verbatim by handing it a service-shaped
    ``sys.argv`` — no engine logic is duplicated here. The entry lives in
    ``engine_main`` (not ``__main__``) because PyInstaller cannot bundle a
    package submodule named ``__main__``; importing it here failed in the frozen
    build and left the engine dead. See ``valkyrie/__main__.py``.
    """
    from .. import engine_main as engine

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
            import traceback
            from .. import winlog
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: starting")
            winlog.info(f"{SERVICE_NAME} service starting", event_id=1001)

            # The engine runs on a daemon thread. If it ever throws during
            # bringup (a failing subsystem, missing dependency, port conflict) or
            # returns early, we must NOT leave the service sitting as a zombie —
            # SCM RUNNING with a dead engine, control API never answering, the UI
            # unable to tell protection is broken. So we (1) log the full reason
            # to the Windows event log + Valkyrie's file log, and (2) signal the
            # service to stop, letting the SCM's restart-on-crash recovery
            # (configured by the installer via `sc failure`) bring it back.
            self._engine_crashed = False

            def _run_guarded() -> None:
                try:
                    run_engine()
                    # run_engine only returns when the engine's own run loop
                    # exits — unexpected while the service is meant to be up.
                    winlog.warning(
                        f"{SERVICE_NAME}: engine run loop exited unexpectedly",
                        event_id=1003)
                except Exception:
                    self._engine_crashed = True
                    winlog.error(
                        f"{SERVICE_NAME}: engine crashed during startup/run — "
                        f"protection is NOT active:\n{traceback.format_exc()}",
                        event_id=1053)
                finally:
                    # Don't linger as a live-but-useless service.
                    try:
                        win32event.SetEvent(self._stop_event)
                    except Exception:
                        pass

            self._engine_thread = threading.Thread(
                target=_run_guarded, name="valkyrie-engine", daemon=True)
            self._engine_thread.start()
            # Tell the SCM we are up, otherwise it times out at ~30s (error 1053).
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)
            winlog.info(f"{SERVICE_NAME} service stopping", event_id=1002)
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: stopped")
            # A crash-driven stop reports a non-zero exit so the SCM applies its
            # failure/restart actions instead of treating this as a clean stop.
            if getattr(self, "_engine_crashed", False):
                try:
                    self.ReportServiceStatus(
                        win32service.SERVICE_STOPPED, win32ExitCode=1)
                except Exception:
                    pass

    return ValkyrieWindowsService


# ---------------------------------------------------------------------------
# Service Control Manager helpers (used by the CLI and the installer)
# ---------------------------------------------------------------------------

def _sc(*args: str) -> int:
    """Run ``sc.exe <args>`` and return its exit code (Windows only).

    IMPORTANT: ``sc.exe`` option/value pairs (``binPath=``, ``start=``,
    ``actions=`` …) must be passed as **two separate tokens** — the key ending
    in ``=`` and then the value — never as one ``"binPath= value"`` string.
    Combining them makes ``sc`` fail to parse the option, which silently leaves
    the service unregistered. Callers here follow that rule.
    """
    rc, out = _sc_out(*args)
    if rc != 0:
        sys.stderr.write(f"sc {' '.join(args)} -> exit {rc}\n{out}\n")
    return rc


def _sc_out(*args: str) -> tuple[int, str]:
    """Like :func:`_sc` but also returns combined stdout/stderr for diagnostics."""
    p = subprocess.run(["sc", *args], capture_output=True, text=True)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _service_exists() -> bool:
    from ..service_manager import get_service_status
    return get_service_status() != "not installed"


# Security descriptor granting the *interactive* user (IU) the right to START
# and STOP this one service, on top of the standard LocalSystem/Administrators
# access. This is what lets the unelevated desktop UI toggle protection with no
# UAC prompt — exactly like a commercial security product's tray switch — while
# still denying that right to network/batch logons and to other services. See
# ADR-0023 for the rationale and the exact ACE breakdown.
#
#   (A;;CCLCSWRPWPDTLOCRRC;;;SY)   LocalSystem — full service control
#   (A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)  Administrators — full control
#   (A;;CCLCSWLOCRRC;;;IU)         Interactive users — query/enumerate (default)
#   (A;;CCLCSWLOCRRC;;;SU)         Service logon users — query (default)
#   (A;;RPWP;;;IU)                 Interactive users — START (RP) + STOP (WP)  ← added
#   S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)  audit failures (default SACL)
_SERVICE_SDDL_WITH_USER_CONTROL = (
    "D:"
    "(A;;CCLCSWRPWPDTLOCRRC;;;SY)"
    "(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
    "(A;;CCLCSWLOCRRC;;;IU)"
    "(A;;CCLCSWLOCRRC;;;SU)"
    "(A;;RPWP;;;IU)"
    "S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
)


def _grant_interactive_service_control() -> int:
    """Let the logged-on user start/stop the service without elevation.

    Best-effort: a failure here only means the tray toggle will need a UAC
    prompt, so it must never fail the install. Returns the ``sc`` exit code.
    """
    return _sc("sdset", SERVICE_NAME, _SERVICE_SDDL_WITH_USER_CONTROL)


def _service_binpath() -> str:
    """The command the SCM launches for the service.

    Must have **no** extra argument: the SCM starts this binary with no args,
    and the no-args path enters the service control dispatcher (which reports
    RUNNING to the SCM). Appending ``run`` here would make the SCM-launched
    process run the engine in the foreground and never talk to the SCM, which
    the SCM reports as error 1053 ("did not respond in a timely fashion").

    Frozen build  -> the exe itself.
    Source build  -> ``python -m valkyrie.apps.service`` (dev/testing).
    """
    if is_frozen():
        return f'"{sys.executable}"'
    return f'"{sys.executable}" -m valkyrie.apps.service'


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
        binpath = _service_binpath()
        # sc option/value pairs are SEPARATE tokens (key ends with '='). The
        # binPath value is pre-quoted so the SCM parses a path containing spaces
        # (e.g. C:\Program Files\Valkyrie\...) correctly.
        rc = _sc("create", SERVICE_NAME,
                 "binPath=", binpath,
                 "start=", "auto",
                 "DisplayName=", SERVICE_DISPLAY_NAME)
        if rc != 0 and _service_exists():
            # Already registered (typical on upgrade/reinstall): update its
            # config instead of failing, so install is idempotent.
            rc = _sc("config", SERVICE_NAME, "binPath=", binpath, "start=", "auto")
        if rc == 0:
            # Restart on crash: 5s, 10s, then every 30s — SCM-native recovery.
            _sc("failure", SERVICE_NAME, "reset=", "86400",
                "actions=", "restart/5000/restart/10000/restart/30000")
            _sc("description", SERVICE_NAME,
                "Valkyrie endpoint protection engine.")
            # Allow the unelevated desktop UI to toggle protection (ADR-0023).
            _grant_interactive_service_control()
        return rc
    if action == "uninstall":
        _sc("stop", SERVICE_NAME)
        return _sc("delete", SERVICE_NAME)
    raise NotImplementedError(f"unknown service action: {action}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_USAGE = (
    "ValkyrieService.exe            run under the SCM (service host; no args)\n"
    "ValkyrieService.exe run        run the engine in the foreground (debug)\n"
    "ValkyrieService.exe install    register the service (auto-start + recovery)\n"
    "ValkyrieService.exe uninstall  stop and remove the service\n"
    "ValkyrieService.exe start|stop control the service via the SCM\n"
)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """ValkyrieService.exe entry point.

    Argument routing is deliberately explicit so that install/recovery is done
    the same reliable way whether it is triggered by the installer
    (``ValkyrieService.exe install``) or the CLI (``valkyrie service install``):
    both go through the ``sc``-based :func:`control`.
    """
    # The service host runs windowless; silence the console windows its child
    # processes (sc.exe, netsh, unbound…) would flash on Windows. No-op elsewhere.
    from .._winquiet import install as _install_winquiet
    _install_winquiet()

    args = list(sys.argv[1:] if argv is None else argv)

    if args:
        cmd = args[0]
        if cmd in ("run", "--console", "console"):
            return run_engine()
        if cmd in ("install", "uninstall", "start", "stop"):
            try:
                return control(cmd)
            except NotImplementedError as exc:
                print(str(exc), file=sys.stderr)
                return 5
        sys.stderr.write(f"unknown argument: {cmd}\n\n{_USAGE}")
        return 2

    # No args. On Windows with pywin32, this is the SCM launch path: enter the
    # service control dispatcher (which reports RUNNING). If we were NOT started
    # by the SCM (e.g. a developer ran the exe in a shell), the dispatcher fails
    # and we fall back to a foreground engine run.
    if is_windows():
        svc_cls = _load_win32_service()
        if svc_cls is not None:
            import servicemanager
            try:
                servicemanager.Initialize()
                servicemanager.PrepareToHostSingle(svc_cls)
                servicemanager.StartServiceCtrlDispatcher()
                return 0
            except Exception:
                return run_engine()

    # Non-Windows or no pywin32: foreground engine run.
    return run_engine()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
