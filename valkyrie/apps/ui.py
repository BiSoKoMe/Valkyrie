"""ValkyrieUI.exe — the native desktop application.

This is the process the user sees. It renders a single-page HTML/CSS/JS
application inside a **native OS webview** (Edge WebView2 on Windows, via
``pywebview``) presented as a frameless, custom-chromed desktop window — no
browser, no address bar, no localhost. It contains **no security engine**:
every figure it shows and every action it takes goes through
:class:`valkyrie.apps.ui_host.Bridge`, which proxies the loopback control API
hosted by ``ValkyrieService.exe`` (see ADR-0017 and ADR-0023).

Layers, top to bottom:

  * the SPA under ``valkyrie/web/app/`` — the visual product (intro animation,
    home START/STOP control, sidebar, live pages);
  * :class:`~valkyrie.apps.ui_host.Bridge` — the JS↔Python surface;
  * :class:`~valkyrie.apps.ui_host.ServiceController` — service lifecycle.

Degradation is deliberate and total: if ``pywebview`` is unavailable (a minimal
dev box, headless CI, or a non-Windows host) the shell opens the same SPA in the
default browser, served same-origin by the engine at ``/app``. The entry point
therefore runs everywhere, and the visual product is identical in both hosts.
"""

from __future__ import annotations

import sys
import threading
import webbrowser
from pathlib import Path
from typing import Optional

from ..config import WEB_PORT
from ..ipc import ControlDenied, ServiceClient, ServiceUnavailable
from ._common import app_version, resource_path
from .ui_host import Bridge

# Same-origin app URL served by the engine (used by the browser fallback so the
# page's fetch()/WebSocket calls are same-origin and need no CORS).
APP_URL = f"http://127.0.0.1:{WEB_PORT}/app"
DASHBOARD_URL = f"http://127.0.0.1:{WEB_PORT}/"

# Native window geometry. A calm, generous canvas — large spacing is part of the
# design language, so the default is roomy but fits a 1366×768 laptop.
_WIN_TITLE = "Valkyrie"
_WIN_W, _WIN_H = 1200, 780
_WIN_MIN = (960, 640)
_BG = "#08080a"


def _app_index() -> Optional[Path]:
    """Absolute path to the bundled SPA entry file, or None if not shipped."""
    idx = resource_path("web", "app", "index.html")
    return idx if idx.exists() else None


def _status_line(client: ServiceClient) -> str:
    try:
        stats = client.stats()
    except ServiceUnavailable:
        return "Valkyrie: protection is off"
    blocked = stats.get("dns_blocked", stats.get("dns_blocked_24h", "?"))
    return f"Valkyrie: protecting — {blocked} blocked (24h)"


# ---------------------------------------------------------------------------
# System-tray icon (protection keeps running when the window is closed)
# ---------------------------------------------------------------------------

def _make_icon_image(size: int = 64):
    """Draw a simple shield glyph so the tray needs no external asset. Replaced
    at build time by the branded ``.ico`` when present."""
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = size // 8
    d.polygon(
        [(size // 2, m), (size - m, m * 2), (size - m, size // 2),
         (size // 2, size - m), (m, size // 2), (m, m * 2)],
        fill=(90, 130, 255, 255),
    )
    return img


def _build_tray(bridge: Bridge):
    """Create (but do not run) the tray icon, wired to the Bridge. Returns the
    icon or None when pystray/Pillow are unavailable."""
    try:
        import pystray
        from pystray import MenuItem as Item
    except Exception:
        return None

    def open_window(icon, item):
        bridge.show_window()

    def toggle_protection(icon, item):
        snap = bridge.status()
        if snap.get("protecting"):
            bridge.stop_protection()
        else:
            bridge.start_protection()

    def protection_label(item):
        return "Turn Protection Off" if bridge.status().get("protecting") else "Turn Protection On"

    def restart_service(icon, item):
        bridge.restart_protection()

    def check_update(icon, item):
        bridge.check_update()

    def quit_ui(icon, item):
        bridge.quit_app()

    menu = pystray.Menu(
        Item("Open Valkyrie", open_window, default=True),
        Item(protection_label, toggle_protection),
        pystray.Menu.SEPARATOR,
        Item("Restart Service", restart_service),
        Item("Check for Updates", check_update),
        pystray.Menu.SEPARATOR,
        Item(f"Valkyrie {app_version()}", None, enabled=False),
        Item("Quit Valkyrie UI", quit_ui),
    )
    return pystray.Icon("valkyrie", _make_icon_image(), "Valkyrie", menu)


# ---------------------------------------------------------------------------
# Native webview host
# ---------------------------------------------------------------------------

def _run_webview(bridge: Bridge, intro: bool, hidden: bool = False) -> bool:
    """Run the native desktop window. Returns False (without side effects) when
    the webview toolkit or the bundled SPA are unavailable, so the caller can
    fall back to the browser.

    ``hidden`` starts the app to the tray with no visible window — the logon
    autostart path, where protection is already running and the user opens the
    window only when they want it."""
    index = _app_index()
    if index is None:
        return False
    try:
        import webview
    except Exception:
        return False

    url = index.as_uri()
    if intro:
        url += "?intro=1"

    window = webview.create_window(
        _WIN_TITLE,
        url=url,
        js_api=bridge,
        width=_WIN_W, height=_WIN_H,
        min_size=_WIN_MIN,
        frameless=True,          # custom titlebar in the SPA — no OS chrome
        easy_drag=False,         # dragging is limited to .pywebview-drag-region
        background_color=_BG,
        text_select=False,
        hidden=hidden,
    )
    bridge.window = window

    # Tray runs on its own thread; pywebview must own the main thread. Closing
    # the window only hides it (protection keeps running); the tray's "Quit"
    # (Bridge.quit_app) is the sole path that destroys the window and returns.
    tray = _build_tray(bridge)
    if tray is not None:
        bridge.tray = tray
        threading.Thread(target=tray.run, name="valkyrie-tray", daemon=True).start()

    try:
        webview.start()  # blocks until the window is destroyed
    finally:
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass
    return True


# ---------------------------------------------------------------------------
# Browser fallback (dev / headless / non-Windows)
# ---------------------------------------------------------------------------

def _run_browser_fallback(bridge: Bridge) -> int:
    """Open the same SPA in the default browser, served same-origin by the
    engine. Falls back to the classic dashboard if the engine is unreachable."""
    client = bridge.client
    target = APP_URL if client.ping() else DASHBOARD_URL
    print(_status_line(client))
    print(f"Opening Valkyrie at {target}")
    webbrowser.open(target)
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # Headless convenience modes (also used by tests / tray shortcuts).
    if "--open" in args:
        webbrowser.open(APP_URL)
        return 0
    if "--status" in args:
        print(_status_line(ServiceClient()))
        return 0

    # --tray starts to the system tray with no window (logon autostart path).
    # --intro forces the introduction to play (preview); otherwise the SPA
    # decides from the per-user first-run flag.
    tray_only = "--tray" in args
    force_intro = "--intro" in args
    bridge = Bridge()
    intro = (force_intro or bridge.first_run()) and not tray_only

    if _run_webview(bridge, intro=intro, hidden=tray_only):
        return 0
    # A tray-only launch has nothing to show without the native shell, so exit
    # quietly rather than opening a browser the user never asked for.
    if tray_only:
        return 0
    return _run_browser_fallback(bridge)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
