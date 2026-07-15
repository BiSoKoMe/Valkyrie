"""ValkyrieUI.exe — the desktop application (system tray + dashboard shell).

This process is what the user sees. It hosts a Windows system-tray icon and
opens the dashboard; it contains **no security engine**. Every live figure and
every control action is obtained from ``ValkyrieService.exe`` over the loopback
IPC channel (:mod:`valkyrie.ipc`).

The tray uses ``pystray`` + ``Pillow`` when present (the packaged build bundles
them). When they are unavailable — a minimal dev environment, or a headless CI —
it degrades to opening the dashboard in the default browser and printing status
to the console, so the entry point still runs everywhere.
"""

from __future__ import annotations

import sys
import webbrowser
from typing import Optional

from ..config import WEB_PORT
from ..ipc import ServiceClient, ServiceUnavailable, ControlDenied
from ._common import app_version

DASHBOARD_URL = f"http://127.0.0.1:{WEB_PORT}/"


def _open_dashboard() -> None:
    webbrowser.open(DASHBOARD_URL)


def _status_line(client: ServiceClient) -> str:
    try:
        stats = client.stats()
    except ServiceUnavailable:
        return "Valkyrie: engine not running"
    blocked = stats.get("dns_blocked_24h", stats.get("dns_blocked", "?"))
    return f"Valkyrie: protecting — {blocked} blocked (24h)"


def _make_icon_image(size: int = 64):
    """A simple shield glyph so the packaged app needs no external asset to draw
    a tray icon. Replaced at build time by the branded ``.ico`` when present."""
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = size // 8
    d.polygon(
        [(size // 2, m), (size - m, m * 2), (size - m, size // 2),
         (size // 2, size - m), (m, size // 2), (m, m * 2)],
        fill=(30, 110, 200, 255),
    )
    return img


def _run_tray() -> int:
    """Run the real system-tray UI. Returns non-zero if pystray is unavailable
    so the caller can fall back."""
    try:
        import pystray
        from pystray import MenuItem as Item
    except Exception:
        return 1

    client = ServiceClient()

    def on_open(icon, item):
        _open_dashboard()

    def on_status(icon, item):
        icon.notify(_status_line(client), "Valkyrie")

    def on_restart(icon, item):
        try:
            client.restart()
            icon.notify("Protection restart requested.", "Valkyrie")
        except (ServiceUnavailable, ControlDenied) as exc:
            icon.notify(str(exc), "Valkyrie")

    def on_stop(icon, item):
        try:
            client.stop()
            icon.notify("Protection stop requested.", "Valkyrie")
        except (ServiceUnavailable, ControlDenied) as exc:
            icon.notify(str(exc), "Valkyrie")

    def on_quit(icon, item):
        icon.stop()

    menu = pystray.Menu(
        Item("Open Dashboard", on_open, default=True),
        Item("Status", on_status),
        pystray.Menu.SEPARATOR,
        Item("Restart Protection", on_restart),
        Item("Stop Protection", on_stop),
        pystray.Menu.SEPARATOR,
        Item(f"Valkyrie {app_version()}", None, enabled=False),
        Item("Quit", on_quit),
    )
    icon = pystray.Icon("valkyrie", _make_icon_image(), "Valkyrie", menu)
    icon.run()
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # Headless convenience modes (also handy for tests / CI).
    if "--open" in args:
        _open_dashboard()
        return 0
    if "--status" in args:
        print(_status_line(ServiceClient()))
        return 0

    rc = _run_tray()
    if rc != 0:
        # No tray toolkit available — degrade gracefully.
        print(_status_line(ServiceClient()))
        print(f"Opening dashboard at {DASHBOARD_URL}")
        _open_dashboard()
        return 0
    return rc


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
