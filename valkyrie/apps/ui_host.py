"""Host-side logic for the Valkyrie desktop application.

``Valkyrie.exe`` is a *thin* desktop shell (see :mod:`valkyrie.apps.ui`): it
renders an HTML/CSS/JS single-page app inside a native OS webview and contains
**no** security engine. Everything it shows is read from ``ValkyrieService.exe``
over the loopback control API (:mod:`valkyrie.ipc`); everything privileged it
does — starting/stopping the protection service, checking for updates — goes
through the Windows Service Control Manager.

This module holds the parts of that shell that are *not* GUI toolkit code, so
they can be unit-tested headlessly and reused by the browser fallback:

  * :class:`ServiceController` — detect the service state, start it and wait for
    it to become *healthy* (SCM ``RUNNING`` **and** the control API answering),
    and stop it. This is the heart of the "zero-friction first launch": the UI
    never asks the user to run a script — it drives the service itself.

  * :class:`Bridge` — the object exposed to JavaScript as ``window.pywebview.api``.
    Its methods are the entire surface the UI can call: live data (proxied from
    the loopback API so the page never has to fight cross-origin CORS), the
    START/STOP controls, first-run state, and window/tray commands.

Nothing here imports a GUI toolkit, ``webview`` or ``pystray``; the shell wires
those to a :class:`Bridge` instance.  Keeping the boundary here means the
lifecycle logic is testable without a display server.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..ipc import ControlDenied, ServiceClient, ServiceUnavailable
from ._common import app_version, is_windows

# Service states (from :func:`valkyrie.service_manager.get_service_status`) that
# mean the SCM has the service fully up. Everything else is a transitional or
# stopped/uninstalled state.
_RUNNING = "running"
_NOT_INSTALLED = "not installed"


def _default_status() -> str:
    """Current SCM state of the ValkyrieShield service, or ``not installed``.

    Imported lazily so this module stays importable (and testable) on machines
    without the Windows service tooling.
    """
    try:
        from ..service_manager import get_service_status
        return get_service_status()
    except Exception:
        return _NOT_INSTALLED


def _default_control(action: str) -> int:
    """Drive the service through the SCM (``start``/``stop``/``restart``).

    Reuses the exact, battle-tested ``sc``-based path the installer and CLI use
    (:func:`valkyrie.apps.service.control`) so there is a single implementation
    of service control in the product.
    """
    from . import service
    if action == "restart":
        service.control("stop")
        # Give the SCM a moment to release the stop before re-starting.
        time.sleep(1.0)
        return service.control("start")
    return service.control(action)


# ---------------------------------------------------------------------------
# Service lifecycle
# ---------------------------------------------------------------------------

@dataclass
class ServiceController:
    """Detect and drive the ValkyrieShield service from the desktop UI.

    The UI process runs unelevated in the user's session; the service runs as
    LocalSystem. The installer grants the interactive user the right to
    start/stop *this one service* (see ADR-0023), so these controls work with no
    UAC prompt — exactly like a commercial security product's tray toggle.

    ``status_fn`` and ``control_fn`` are injectable so the lifecycle can be
    exercised deterministically in tests without a real SCM.
    """

    status_fn: Callable[[], str] = _default_status
    control_fn: Callable[[str], int] = _default_control
    client: ServiceClient = field(default_factory=ServiceClient)
    # Health-wait tuning. Deliberately generous: a cold engine start (blocklist
    # load, DB open, resolver bring-up) can take a few seconds.
    poll_interval: float = 0.35
    start_timeout: float = 25.0
    stop_timeout: float = 12.0
    sleep: Callable[[float], None] = time.sleep

    # -- observation ---------------------------------------------------------
    def state(self) -> str:
        return self.status_fn()

    def installed(self) -> bool:
        return self.state() != _NOT_INSTALLED

    def healthy(self) -> bool:
        """True when the control API answers — i.e. the loopback dashboard has
        finished binding and we can pull live numbers from the engine."""
        return self.client.ping()

    def snapshot(self) -> dict:
        """A compact status object the UI polls to drive its state machine.

        Two distinct signals, deliberately separated:

          * ``protecting`` — the SCM reports the engine **process** RUNNING. The
            engine begins enforcing (DNS sinkhole, firewall, detection) as it
            comes up; this is what the home screen binds to. The service reports
            RUNNING to the SCM as soon as it starts, so this flips true within a
            second of a start.
          * ``connected`` (== ``healthy``) — the engine's **loopback control
            API** is answering. This binds *last*, only after the slow,
            network-touching bringup steps (firewall load, resolver launch, root
            hints, upstream probe). It gates *live data*, not protection: the
            engine can be protecting for many seconds before the API answers.

        Tying "protecting" to the API answering (as we used to) made a perfectly
        healthy but still-booting engine look like a failed start — the source of
        the "Couldn't start protection" dialog on real machines, where that
        bringup is real work rather than the CI safe-mode no-op.
        """
        state = self.state()
        running = state == _RUNNING
        connected = self.healthy() if running else False
        return {
            "service_state": state,
            "installed": state != _NOT_INSTALLED,
            "running": running,
            # "healthy"/"connected": the live-data link (control API answering).
            "healthy": connected,
            "connected": connected,
            # "protecting": the engine process is up and enforcing.
            "protecting": running,
            "transitioning": state in ("starting", "stopping", "continuing", "pausing"),
        }

    # -- control -------------------------------------------------------------
    def ensure_running(self, timeout: Optional[float] = None) -> dict:
        """Ensure protection is on, starting the service if necessary, and wait
        until the engine **process** is RUNNING.

        Success is gated on the SCM reaching RUNNING — i.e. the engine is up and
        enforcing — **not** on the loopback control API answering. That API binds
        last (after the resolver/firewall/root-hints bringup), so waiting for it
        here made a healthy-but-still-booting engine report a failed start. The
        live-data link is established separately by the UI poller.

        Returns a result dict: ``{ok, state, healthy, connected, protecting,
        reason, detail}``. ``reason`` is one of ``already_running``, ``started``,
        ``not_installed``, ``permission_denied``, ``timeout``, ``error`` so the
        UI can react precisely — never fail silently.
        """
        timeout = self.start_timeout if timeout is None else timeout

        if not self.installed():
            return self._result(False, "not_installed")

        # Already up (engine process RUNNING) — nothing to do.
        if self.state() == _RUNNING:
            return self._result(True, "already_running")

        try:
            rc = self.control_fn("start")
        except PermissionError:
            return self._result(False, "permission_denied")
        except Exception as exc:  # noqa: BLE001 - surface any SCM failure cleanly
            # The control call raised, but the service may still be coming up
            # (e.g. it was already mid-start): trust the SCM state over the rc.
            if self._wait_running(timeout):
                return self._result(True, "started")
            return self._result(False, "error", detail=str(exc))

        # sc's access-denied exit code is 5. If we're genuinely not running,
        # that's a real permission problem the UI should surface distinctly.
        if rc == 5:
            if self.state() == _RUNNING:
                return self._result(True, "started")
            return self._result(False, "permission_denied", detail="sc start rc=5")

        # rc 0, 1056 ("already running"), or any other code: the authoritative
        # signal is whether the SCM reaches RUNNING. Succeed the moment the
        # engine process is up; the control-API link catches up in the poller.
        if self.state() == _RUNNING or self._wait_running(timeout):
            return self._result(True, "started")
        return self._result(False, "timeout", detail=f"sc start rc={rc}")

    def stop(self, timeout: Optional[float] = None) -> dict:
        """Stop the protection service and wait for it to leave RUNNING."""
        timeout = self.stop_timeout if timeout is None else timeout
        if not self.installed():
            return self._result(True, "not_installed")
        try:
            rc = self.control_fn("stop")
        except PermissionError:
            return self._result(False, "permission_denied")
        except Exception as exc:  # noqa: BLE001
            return self._result(False, "error", detail=str(exc))
        if rc not in (0, 1062):  # 1062 = "service has not been started"
            reason = "permission_denied" if rc == 5 else "error"
            if self._wait_stopped(timeout):
                return self._result(True, "stopped")
            return self._result(False, reason, detail=f"sc stop rc={rc}")
        if self._wait_stopped(timeout):
            return self._result(True, "stopped")
        return self._result(False, "timeout")

    def restart(self, timeout: Optional[float] = None) -> dict:
        self.stop(timeout)
        return self.ensure_running(timeout)

    # -- helpers -------------------------------------------------------------
    def _wait_running(self, timeout: float) -> bool:
        """Wait until the SCM reports the engine process RUNNING.

        This is fast — the service reports RUNNING to the SCM as soon as it hands
        off to the engine thread — so a start feels instant even though the
        engine keeps warming up (and its control API keeps binding) behind it.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.state() == _RUNNING:
                return True
            self.sleep(self.poll_interval)
        return self.state() == _RUNNING

    def _wait_stopped(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.state() != _RUNNING:
                return True
            self.sleep(self.poll_interval)
        return self.state() != _RUNNING

    def _result(self, ok: bool, reason: str, detail: str = "") -> dict:
        snap = self.snapshot()
        return {
            "ok": ok,
            "reason": reason,
            "detail": detail,
            "state": snap["service_state"],
            "healthy": snap["healthy"],
            "connected": snap["connected"],
            "protecting": snap["protecting"],
        }


# ---------------------------------------------------------------------------
# First-run / per-user UI state
# ---------------------------------------------------------------------------

def _ui_state_path() -> Path:
    from ..platform_paths import get_layout
    return get_layout().user_data_dir / "ui_state.json"


def load_ui_state() -> dict:
    try:
        return json.loads(_ui_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_ui_state(state: dict) -> None:
    path = _ui_state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass


def is_first_run() -> bool:
    """True until the cinematic introduction has been shown once for this user.

    Honoured by :meth:`Bridge.first_run`; the intro plays only when this is True
    (or the app is launched with ``--intro`` to preview it).
    """
    return not bool(load_ui_state().get("intro_seen"))


def mark_intro_seen() -> None:
    state = load_ui_state()
    state["intro_seen"] = True
    state["intro_seen_version"] = app_version()
    save_ui_state(state)


# ---------------------------------------------------------------------------
# JS bridge — the entire surface the SPA can call
# ---------------------------------------------------------------------------

class Bridge:
    """Exposed to the page as ``window.pywebview.api``.

    Two kinds of method:

      * **Data** (``live``, ``page``) — proxied from the loopback control API so
        the page gets JSON without cross-origin CORS friction. The UI never
        talks to the engine directly; it asks the Bridge, the Bridge asks the
        service. That keeps the UI/engine boundary exactly where ADR-0017 put it.

      * **Control** (``start_protection`` …) and **shell** (window/tray) — the
        privileged actions a web page cannot do on its own.

    Every method returns plain JSON-serialisable data and swallows transport
    errors into an explicit shape, so a momentarily-unavailable service degrades
    the UI to a calm "connecting" state instead of throwing.
    """

    def __init__(self, controller: Optional[ServiceController] = None,
                 client: Optional[ServiceClient] = None) -> None:
        self.controller = controller or ServiceController()
        self.client = client or self.controller.client
        # Set by the shell once the native window exists. None in headless/tests.
        self.window: Any = None
        self.tray: Any = None
        self._on_quit: Optional[Callable[[], None]] = None

    # -- meta ----------------------------------------------------------------
    def app_info(self) -> dict:
        from ..platform_paths import get_layout
        try:
            mode = get_layout().mode
        except Exception:
            mode = "unknown"
        return {
            "version": app_version(),
            "mode": mode,
            "platform": "windows" if is_windows() else sys.platform,
            "web_port": self.client.port,
            "first_run": is_first_run(),
        }

    def first_run(self) -> bool:
        return is_first_run()

    def mark_intro_complete(self) -> bool:
        mark_intro_seen()
        return True

    # -- live data (polled ~1 Hz by the page) --------------------------------
    def status(self) -> dict:
        return self.controller.snapshot()

    def live(self) -> dict:
        """Bundled hot payload for the header + home + activity feed in one hop.

        Combines the status snapshot with the last stats and recent events. When
        the service is down every field degrades to a safe empty value and
        ``status.protecting`` is False — the page reads that and shows its
        "Protection off" resting state, not an error.
        """
        snap = self.controller.snapshot()
        stats: dict = {}
        events: list = []
        if snap["healthy"]:
            try:
                stats = self.client.stats()
                events = self.client.events()
            except (ServiceUnavailable, ControlDenied):
                snap["protecting"] = False
        return {"status": snap, "stats": stats, "events": events}

    # -- per-page data (fetched on navigation) -------------------------------
    def page(self, name: str) -> dict:
        """Heavier, page-specific data. Each branch is a thin proxy over an
        existing API endpoint; unknown pages return an empty object so the UI can
        add pages without a Bridge change breaking the call."""
        try:
            if name == "intelligence":
                return self.client.intelligence()
            if name == "telemetry":
                return self.client.telemetry_status()
            if name in ("threats", "network"):
                return self._edr_bundle()
            if name == "privacy":
                return self._safe_get("/api/stats/cleaned")
            if name == "identity":
                return {
                    "mac": self._safe_get("/api/mac/status"),
                    "vpn": self._safe_get("/api/vpn/status"),
                    "zero_log": self._safe_get("/api/zero-log/status"),
                }
        except (ServiceUnavailable, ControlDenied):
            return {}
        except Exception:
            return {}
        return {}

    def _edr_bundle(self) -> dict:
        return {
            "stats": self._safe_get("/api/edr/stats"),
            "incidents": self._safe_get("/api/edr/incidents"),
        }

    def _safe_get(self, path: str) -> Any:
        try:
            return self.client._request("GET", path)  # noqa: SLF001 - intentional reuse
        except (ServiceUnavailable, ControlDenied):
            return {}
        except Exception:
            return {}

    # -- controls ------------------------------------------------------------
    def start_protection(self) -> dict:
        return self.controller.ensure_running()

    def stop_protection(self) -> dict:
        return self.controller.stop()

    def restart_protection(self) -> dict:
        return self.controller.restart()

    def check_update(self) -> dict:
        """Best-effort update check via the bundled updater. Never raises into
        the UI — a failure surfaces as ``{available: False, error: ...}``."""
        try:
            from ..updater import Updater  # type: ignore
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "error": f"updater unavailable: {exc}"}
        try:
            upd = Updater()
            info = upd.check() if hasattr(upd, "check") else {}
            return info if isinstance(info, dict) else {"available": False}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "error": str(exc)}

    def system_log(self, limit: int = 200) -> dict:
        """Tail of Valkyrie's operational log — service start/stop and, crucially,
        any engine crash traceback (written by the service host on failure).

        Read straight off disk, so it answers "why won't protection start?" even
        when the engine is down and the control API is unreachable. Returns the
        newest ``limit`` lines (oldest first) plus the absolute path.
        """
        try:
            from ..config import LOG_DIR
            path = LOG_DIR / "valkyrie-events.log"
            n = max(1, min(int(limit), 1000))
            text = path.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()[-n:]
            return {"path": str(path), "lines": lines}
        except OSError:
            from ..config import LOG_DIR
            return {"path": str(LOG_DIR / "valkyrie-events.log"), "lines": []}
        except Exception as exc:  # noqa: BLE001
            return {"path": "", "lines": [], "error": str(exc)}

    def open_external(self, url: str) -> bool:
        """Open a link in the user's real browser (docs, support). Guarded to
        http(s) only so the bridge can't be coaxed into launching arbitrary
        local handlers."""
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            webbrowser.open(url)
            return True
        return False

    # -- window / tray shell -------------------------------------------------
    def minimize(self) -> bool:
        if self.window is not None:
            try:
                self.window.minimize()
                return True
            except Exception:
                return False
        return False

    def hide_to_tray(self) -> bool:
        """Hide the window; the service keeps protecting and the tray icon stays.
        This is the default close behaviour — closing the window never stops
        protection."""
        if self.window is not None:
            try:
                self.window.hide()
                return True
            except Exception:
                return False
        return False

    def show_window(self) -> bool:
        if self.window is not None:
            try:
                self.window.show()
                return True
            except Exception:
                return False
        return False

    def quit_app(self) -> bool:
        """Quit the desktop UI only — protection (the service) continues."""
        if self._on_quit is not None:
            try:
                self._on_quit()
            except Exception:
                pass
        if self.tray is not None:
            try:
                self.tray.stop()
            except Exception:
                pass
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                pass
        return True


__all__ = [
    "ServiceController", "Bridge",
    "is_first_run", "mark_intro_seen", "load_ui_state", "save_ui_state",
]
