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

# Microsoft's Evergreen WebView2 runtime bootstrapper (official, stable link).
# The installer installs the runtime; this is the in-app repair path if it is
# somehow missing at launch.
WEBVIEW2_DOWNLOAD_URL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"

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
    """On Windows the pywebview WinForms/WebView2 backend needs pythonnet's CLR
    (`clr`). If it can't import, the window can't be created — so a frozen build
    that dropped pythonnet is caught here rather than at the user's first launch.
    Off Windows there is no CLR requirement."""
    if not is_windows():
        return True
    try:
        import clr  # noqa: F401
        return True
    except Exception:
        return False


def _webview2_installed() -> bool:
    """True if the Edge WebView2 runtime is present (Windows only).

    Checked via the runtime's Evergreen client key in either the per-machine or
    WOW6432 hive. Off Windows this is not applicable, so we return True and let
    the toolkit decide.
    """
    if not is_windows():
        return True
    try:
        import winreg
    except Exception:
        return True
    guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"  # WebView2 runtime client id
    subkeys = (
        r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\\" + guid,
        r"SOFTWARE\Microsoft\EdgeUpdate\Clients\\" + guid,
    )
    for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for sub in subkeys:
            try:
                with winreg.OpenKey(root, sub) as k:
                    pv, _ = winreg.QueryValueEx(k, "pv")
                    if pv and pv not in ("", "0.0.0.0"):
                        return True
            except OSError:
                continue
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
    is sound.

    Two classes of signal, deliberately separated:

      * **Build integrity** (gates the exit code): the SPA is bundled, pywebview
        imports, and the pythonnet/clr backend imports. If any of these fail the
        frozen build is broken and could only fall back — so CI must fail. This
        is what the packaging smoke test asserts.
      * **Runtime environment** (informational only): whether the Edge WebView2
        runtime is present on *this* machine. That is provisioned by the
        installer and re-checked at launch, so it must not fail a build on a CI
        runner whose runtime registration differs.

    Prints a machine-greppable one-liner plus a short diagnosis.
    """
    idx = bool(_app_index())
    wv = _webview_importable()
    backend = _backend_importable()
    wv2 = _webview2_installed()
    build_ok = idx and wv and backend
    print(f"Valkyrie selfcheck: spa={'ok' if idx else 'MISSING'} "
          f"webview={'ok' if wv else 'MISSING'} "
          f"backend={'ok' if backend else 'MISSING'} "
          f"webview2_runtime={'ok' if wv2 else 'absent(installed by setup)'} "
          f"frozen={is_frozen()} "
          f"=> build_{'OK' if build_ok else 'BROKEN'}")
    if not build_ok:
        if not idx:
            print("  - bundled SPA (web/app/index.html) not found")
        if not wv:
            print("  - pywebview not importable (package not bundled)")
        if not backend:
            print("  - pythonnet/clr backend not importable (window cannot be created)")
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

    url = index.as_uri()
    if intro:
        url += "?intro=1"

    # Create the window and enter the GUI loop. Any failure here — most often a
    # missing WebView2 runtime or an un-frozen backend — must be caught (not just
    # the import above) so the caller can show a native message instead of the
    # process dying silently in a windowed build.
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

        webview.start()  # blocks until the window is destroyed
        return True
    except Exception as exc:  # noqa: BLE001 - report, then let main() handle it
        sys.stderr.write(f"[valkyrie-ui] native window failed to start: {exc}\n")
        return False
    finally:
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

    In the **installed product** this must behave like an application, not a web
    page: show a native dialog and, if the WebView2 runtime is missing, offer to
    install it — never dump the user into a browser (which is how the app ended
    up "going to Google"). Only a **source/dev** run opens the browser preview,
    where that is a convenience rather than the product.
    """
    if is_frozen():
        if not _webview2_installed():
            wants = _native_message(
                "Valkyrie",
                "Valkyrie needs the Microsoft Edge WebView2 runtime to show its "
                "window. Protection is installed and will keep running in the "
                "background.\n\nInstall the WebView2 runtime now?",
                ask=True,
            )
            if wants:
                webbrowser.open(WEBVIEW2_DOWNLOAD_URL)
            return 0
        _native_message(
            "Valkyrie",
            "Valkyrie's window could not start on this system. Protection is "
            "installed and running in the background. Please reinstall Valkyrie "
            "or contact support if this continues.",
        )
        return 1

    # Source / developer run: the browser preview is a convenience here.
    client = bridge.client
    target = APP_URL if client.ping() else DASHBOARD_URL
    print(_status_line(client))
    print(f"[dev] native webview unavailable — opening preview at {target}")
    webbrowser.open(target)
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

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
