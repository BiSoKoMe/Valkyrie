"""Valkyrie.exe — the native desktop application.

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

Degradation is deliberate and bounded. The native window needs the **Edge
WebView2 runtime** (Microsoft's redistributable, installed by the installer);
when it genuinely cannot start, the *installed* product shows a native dialog and
offers to install the runtime — it never silently opens a web browser, because a
browser (or a browser landing on a search page) is exactly the "this is a dev
tool" experience the product exists to avoid. Only a **source/dev** run, where a
browser preview is a convenience rather than the product, opens the SPA in the
browser (served same-origin by the engine at ``/app``).
"""

from __future__ import annotations

import sys
import threading
import webbrowser
from pathlib import Path
from typing import Optional

from ..config import WEB_PORT
from ..ipc import ControlDenied, ServiceClient, ServiceUnavailable
from ._common import app_version, is_frozen, is_windows, resource_path
from .ui_host import Bridge

# Same-origin app URL served by the engine (used by the dev browser preview so
# the page's fetch()/WebSocket calls are same-origin and need no CORS).
APP_URL = f"http://127.0.0.1:{WEB_PORT}/app"
DASHBOARD_URL = f"http://127.0.0.1:{WEB_PORT}/"

# The window renders in Valkyrie's OWN bundled Chromium (Qt WebEngine) — never
# Microsoft Edge/WebView2 (ADR-0024). We pin pywebview to the Qt backend and
# qtpy to PySide6 so nothing in the frozen product reaches for a system runtime.
GUI_BACKEND = "qt"
import os as _os
_os.environ.setdefault("QT_API", "pyside6")
_os.environ.setdefault("PYWEBVIEW_GUI", "qt")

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


# ---------------------------------------------------------------------------
# Environment probes — why the native window can/can't run (also `--selfcheck`)
# ---------------------------------------------------------------------------

def _webview_importable() -> bool:
    try:
        import webview  # noqa: F401
        return True
    except Exception:
        return False


def _backend_importable() -> bool:
    """True if the bundled Chromium renderer (Qt WebEngine, via qtpy → PySide6)
    is importable. This is what draws the window; if it can't import, a frozen
    build that dropped PySide6/QtWebEngine is caught here rather than at the
    user's first launch. Platform-independent — Qt WebEngine ships its own
    Chromium on every OS, so there is no Microsoft/WebView2 runtime to check."""
    try:
        import qtpy  # noqa: F401
        from qtpy import QtWebEngineWidgets  # noqa: F401
        return True
    except Exception:
        return False


def _native_message(title: str, text: str, ask: bool = False) -> bool:
    """Show a real OS dialog (never a browser). Returns True if the user chose
    the affirmative action on an ``ask`` dialog. Falls back to stderr where no
    GUI message API exists."""
    if is_windows():
        try:
            import ctypes
            MB_YESNO, MB_ICONINFO, MB_OK = 0x4, 0x40, 0x0
            style = (MB_YESNO if ask else MB_OK) | MB_ICONINFO
            rc = ctypes.windll.user32.MessageBoxW(None, text, title, style)
            return rc == 6  # IDYES
        except Exception:
            pass
    sys.stderr.write(f"{title}: {text}\n")
    return False


def selfcheck() -> int:
    """Report whether the native desktop window can run. Exit 0 if the *build*
    is sound (the SPA is bundled, pywebview imports, and the bundled Chromium /
    Qt WebEngine renderer imports). Everything the window needs ships *inside*
    the product — there is no Microsoft/WebView2 runtime to probe — so this fully
    determines whether the frozen build can draw its window. The packaging smoke
    test gates the build on it.

    Prints a machine-greppable one-liner plus a short diagnosis.
    """
    idx = bool(_app_index())
    wv = _webview_importable()
    backend = _backend_importable()
    build_ok = idx and wv and backend
    print(f"Valkyrie selfcheck: spa={'ok' if idx else 'MISSING'} "
          f"webview={'ok' if wv else 'MISSING'} "
          f"chromium={'ok' if backend else 'MISSING'} "
          f"engine=qtwebengine(bundled) "
          f"frozen={is_frozen()} "
          f"=> build_{'OK' if build_ok else 'BROKEN'}")
    if not build_ok:
        if not idx:
            print("  - bundled SPA (web/app/index.html) not found")
        if not wv:
            print("  - pywebview not importable (package not bundled)")
        if not backend:
            print("  - bundled Chromium (qtpy/PySide6 QtWebEngine) not importable "
                  "(window cannot be created)")
    return 0 if build_ok else 1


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

def _serve_app(app_dir: Path):
    """Serve the SPA directory over a loopback HTTP origin bound to an ephemeral
    port. Returns ``(base_url, httpd)`` or ``None`` if a server can't be started.

    Static files only — the API is provided by the in-process JS bridge, so a
    404 for ``/api/*`` here is harmless. Bound to 127.0.0.1 so nothing off the
    machine can reach it."""
    try:
        import functools
        import http.server

        class _Handler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):  # keep the windowed app quiet
                pass

        handler = functools.partial(_Handler, directory=str(app_dir))
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, name="valkyrie-ui-http",
                         daemon=True).start()
        return f"http://127.0.0.1:{port}", httpd
    except Exception:
        return None


def _run_webview(bridge: Bridge, intro: bool, hidden: bool = False) -> bool:
    """Run the native desktop window. Returns False (without side effects) when
    the webview toolkit or the bundled SPA are unavailable, so the caller can
    fall back to the browser.

    ``hidden`` starts the app to the tray with no visible window — the logon
    autostart path, where protection is already running and the user opens the
    window only when they want it."""
    index = _app_index()
    # Diagnostics: record exactly which SPA path we resolved (and whether it
    # exists) so a "File not found" in the window is never a mystery. Handing
    # WebView2 a non-existent path is what produces the Edge ERR_FILE_NOT_FOUND
    # page, so we refuse to do it and fall back to a native dialog instead.
    try:
        from .. import winlog
        winlog.info(f"UI: SPA index -> {index} (exists={bool(index and index.exists())}, "
                    f"frozen={is_frozen()})", event_id=1100)
    except Exception:
        pass
    if index is None or not index.exists():
        return False
    try:
        import webview
    except Exception:
        return False

    # Serve the SPA over a private loopback HTTP origin instead of a file:// URL.
    # A file:// URL with a query string (…/index.html?intro=1) can be mis-parsed
    # by a Chromium renderer as a literal filename → "File not found"; http avoids
    # every such quirk, and the JS bridge (window.pywebview.api) works identically.
    serve = _serve_app(index.parent)
    if serve is not None:
        base, httpd = serve
        url = f"{base}/{index.name}" + ("?intro=1" if intro else "")
    else:  # extremely unlikely — degrade to file:// rather than not opening
        httpd = None
        url = index.as_uri() + ("?intro=1" if intro else "")

    try:
        from .. import winlog
        winlog.info(f"UI: window url -> {url} (engine=qtwebengine)", event_id=1101)
    except Exception:
        pass

    # Create the window and enter the GUI loop. Any failure here — a missing Qt
    # WebEngine (Chromium) backend, most likely — must be caught (not just the
    # import above) so the caller can show a native message instead of the process
    # dying silently in a windowed build.
    tray = None
    try:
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

        # Pin the renderer to Valkyrie's bundled Chromium (Qt WebEngine); never
        # the system Edge/WebView2.
        webview.start(gui=GUI_BACKEND)  # blocks until the window is destroyed
        return True
    except Exception as exc:  # noqa: BLE001 - report, then let main() handle it
        sys.stderr.write(f"[valkyrie-ui] native window failed to start: {exc}\n")
        return False
    finally:
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# When the native window can't run
# ---------------------------------------------------------------------------

def _handle_no_webview(bridge: Bridge) -> int:
    """The native window could not start.

    Because Valkyrie bundles its own Chromium (Qt WebEngine), the only way this
    happens in the **installed product** is a genuinely broken build/system — so
    it must behave like an application, not a web page: show a native dialog and
    **never** open a browser. Protection is unaffected (the service runs
    independently). Only a **source/dev** run opens the browser preview, where
    that is a convenience rather than the product.
    """
    if is_frozen():
        _native_message(
            "Valkyrie",
            "Valkyrie's window could not start on this system. Protection is "
            "installed and running in the background.\n\nPlease reinstall Valkyrie "
            "or contact support if this continues.",
        )
        return 1

    # Source / developer run: the browser preview is a convenience here.
    client = bridge.client
    target = APP_URL if client.ping() else DASHBOARD_URL
    print(_status_line(client))
    print(f"[dev] native window unavailable — opening preview at {target}")
    webbrowser.open(target)
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # This is a windowed process; silence the console windows its child
    # processes (sc.exe, netsh, powershell, unbound…) would otherwise flash on
    # Windows. Must run before anything spawns a subprocess. No-op off Windows.
    from .._winquiet import install as _install_winquiet
    _install_winquiet()

    # Headless convenience modes (also used by tests / tray shortcuts / CI).
    if "--selfcheck" in args:
        return selfcheck()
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
    # quietly rather than surfacing a dialog the user never asked for.
    if tray_only:
        return 0
    return _handle_no_webview(bridge)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
