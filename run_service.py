"""ValkyrieService.exe — the Windows Service that runs the agent headless.

A security tool should protect the machine from boot, before any user logs in,
so the DNS filter / firewall / detection engine run as a Windows Service (as
LocalSystem) rather than only when someone is signed in. This wraps the Valkyrie
agent in the Service Control Manager (SCM) protocol via pywin32.

The installer calls, and an admin may call:
    ValkyrieService.exe install     # register the service (auto-start)
    ValkyrieService.exe start
    ValkyrieService.exe stop
    ValkyrieService.exe remove

pywin32 is Windows-only; this module imports it lazily so it can still be
imported (and unit-checked) on other platforms without error.
"""

from __future__ import annotations

import sys
import threading

try:
    import win32serviceutil
    import win32service
    import win32event
    import servicemanager
    _HAVE_PYWIN32 = True
except Exception:               # noqa: BLE001 — absent on non-Windows / no pywin32
    _HAVE_PYWIN32 = False


if _HAVE_PYWIN32:

    class ValkyrieService(win32serviceutil.ServiceFramework):
        _svc_name_ = "Valkyrie"
        _svc_display_name_ = "Valkyrie Privacy & Security Agent"
        _svc_description_ = ("Local-first DNS filtering, IP firewall, and "
                             "endpoint detection. Runs the Valkyrie agent and "
                             "its dashboard in the background.")

        def __init__(self, args) -> None:
            super().__init__(args)
            self._stop_evt = win32event.CreateEvent(None, 0, 0, None)
            self._agent = None

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            # Ask the agent to shut down cleanly if it exposes a stopper, then
            # signal our wait loop.
            try:
                if self._agent is not None and hasattr(self._agent, "request_stop"):
                    self._agent.request_stop()
            except Exception:
                pass
            win32event.SetEvent(self._stop_evt)

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""))
            t = threading.Thread(target=self._run_agent, daemon=True,
                                 name="valkyrie-agent")
            t.start()
            win32event.WaitForSingleObject(self._stop_evt, win32event.INFINITE)

        def _run_agent(self) -> None:
            # Headless: run the DNS/firewall/dashboard agent with no terminal UI.
            sys.argv = ["ValkyrieService", "--web", "--no-ui"]
            try:
                from valkyrie.__main__ import main as agent_main
                agent_main()
            except Exception as exc:   # noqa: BLE001
                try:
                    servicemanager.LogErrorMsg(f"Valkyrie agent crashed: {exc}")
                except Exception:
                    pass


def main() -> None:
    import multiprocessing
    multiprocessing.freeze_support()

    if not _HAVE_PYWIN32:
        sys.stderr.write(
            "ValkyrieService requires Windows + pywin32. "
            "On other platforms run: python -m valkyrie --web --no-ui\n")
        sys.exit(2)

    if len(sys.argv) == 1:
        # Started by the SCM with no arguments -> run as a service.
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(ValkyrieService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        # install / start / stop / remove ...
        win32serviceutil.HandleCommandLine(ValkyrieService)


if __name__ == "__main__":
    main()
