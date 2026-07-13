"""Valkyrie.exe — the desktop entry point (windowed, no console).

Clicking "Valkyrie" in the Start Menu runs this. It opens the Valkyrie dashboard
in the default browser. If the background Valkyrie service is already running
(the normal installed case) it simply opens the UI; if not — e.g. a portable
install with no service, or the service is stopped — it starts the agent in this
process first, then opens the UI once the dashboard is up.

Built into Valkyrie.exe by packaging/valkyrie_app.spec with console=False, so no
console window ever appears. For development keep using `python -m valkyrie`.
"""

from __future__ import annotations

import sys
import threading
import time
import urllib.request
import webbrowser

_DASH_HOST = "127.0.0.1"


def _dashboard_url(port: int) -> str:
    return f"http://{_DASH_HOST}:{port}"


def _service_up(port: int, timeout: float = 1.5) -> bool:
    """True if a Valkyrie dashboard is already answering on this port."""
    try:
        with urllib.request.urlopen(_dashboard_url(port) + "/api/events",
                                    timeout=timeout):
            return True
    except Exception:
        return False


def _wait_then_open(port: int) -> None:
    """Open the browser once the local dashboard starts answering."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _service_up(port, timeout=1.0):
            webbrowser.open(_dashboard_url(port))
            return
        time.sleep(0.5)
    # Open anyway as a last resort so the user sees *something*.
    webbrowser.open(_dashboard_url(port))


def main() -> None:
    import multiprocessing
    multiprocessing.freeze_support()

    # Resolve the configured dashboard port (honors config file / env overrides).
    try:
        from valkyrie.config import WEB_PORT as port
    except Exception:
        port = 8090

    if _service_up(port):
        # The service already runs the agent — just surface the UI.
        webbrowser.open(_dashboard_url(port))
        return

    # No running agent: start one in-process, and open the browser when it's up.
    threading.Thread(target=_wait_then_open, args=(port,), daemon=True).start()
    # Run the agent with the dashboard, no terminal UI (there is no console).
    sys.argv = ["Valkyrie", "--web", "--no-ui"]
    from valkyrie.__main__ import main as agent_main
    agent_main()


if __name__ == "__main__":
    main()
