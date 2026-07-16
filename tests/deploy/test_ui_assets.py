"""Tests for the bundled desktop SPA assets and their packaging.

The desktop UI is a set of static files under ``valkyrie/web/app`` that
``Valkyrie.exe`` renders in a native webview. These tests guard the two ways
that bundle can silently break in a frozen build:

  * the files must exist and be **self-contained** — a strict offline product
    must never reference an external stylesheet, script, or font over http(s);
  * the PyInstaller spec must actually ship the ``web/app`` directory, and the
    Inno installer must launch the desktop UI (not a browser).

Run: .venv/bin/python -m pytest tests/deploy/test_ui_assets.py
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

REPO = Path(__file__).resolve().parents[2]
APP = REPO / "valkyrie" / "web" / "app"
FILES = ["index.html", "app.css", "app.js", "intro.js", "mock.js"]


def test_app_bundle_present():
    for f in FILES:
        assert (APP / f).is_file(), f"missing SPA asset: {f}"


def test_index_references_local_assets_only():
    html = (APP / "index.html").read_text(encoding="utf-8")
    assert 'href="app.css"' in html
    assert 'src="app.js"' in html
    # No external resource *loads* anywhere in the shipped shell — a strict
    # offline product. We flag only genuine loads: a src=/href=/url()/@import/
    # fetch() pointing at an external origin. Legitimate non-loads are ignored:
    #   • XML namespaces (http://www.w3.org/...) — not network requests;
    #   • loopback (the engine's own API, http://127.0.0.1 / localhost);
    #   • openExternal("https://…") — opened in the user's browser, not loaded.
    load = re.compile(r"""(?:src|href)\s*=\s*['"]\s*(https?://[^'"]+)|url\(\s*['"]?\s*(https?://[^)'"]+)|@import\s+['"]?(https?://[^'";]+)|fetch\(\s*['"](https?://[^'"]+)""", re.I)
    for asset in FILES:
        text = (APP / asset).read_text(encoding="utf-8")
        for m in load.finditer(text):
            origin = next(g for g in m.groups() if g)
            if "127.0.0.1" in origin or "localhost" in origin or "www.w3.org" in origin:
                continue
            raise AssertionError(f"{asset} loads an external resource: {origin}")


def test_mock_is_dev_only_guarded():
    # mock.js must no-op unless ?mock= is present, so it can never feed fake data
    # into the shipped product.
    text = (APP / "mock.js").read_text(encoding="utf-8")
    assert 'has("mock")' in text


def test_pyinstaller_spec_bundles_app_dir():
    spec = (REPO / "packaging" / "pyinstaller" / "valkyrie.spec").read_text(encoding="utf-8")
    assert "web/app" in spec or "web', 'app'" in spec or 'web", "app"' in spec


def test_installer_launches_desktop_ui():
    iss = (REPO / "packaging" / "inno" / "Valkyrie.iss").read_text(encoding="utf-8")
    # The service is registered + started, then the desktop app is launched.
    assert "ValkyrieService.exe" in iss and "install" in iss
    assert "Valkyrie.exe" in iss
    # No shortcut or launch opens a browser at the local dashboard — the product
    # is the native app, never a localhost web page. (The only external URL the
    # installer may contain is Microsoft's VC++ redistributable, served from
    # aka.ms — the standard C++ runtime, not a browser engine.)
    assert "127.0.0.1" not in iss and "localhost" not in iss
    MS_HOSTS = ("microsoft.com", "aka.ms")
    for line in iss.splitlines():
        if "http://" in line or "https://" in line:
            assert any(h in line for h in MS_HOSTS), \
                f"unexpected external URL in installer: {line.strip()}"


def test_installer_is_independent_of_webview2():
    # Valkyrie ships its own Chromium (Qt WebEngine); the installer must NOT
    # detect, download, or install Microsoft Edge/WebView2 (ADR-0024). We check
    # the *mechanics* are gone (a comment may still mention the word to explain
    # the choice): no runtime download, no registry detection, no bootstrapper.
    iss = (REPO / "packaging" / "inno" / "Valkyrie.iss").read_text(encoding="utf-8")
    assert "MicrosoftEdgeWebview2Setup" not in iss
    assert "WebView2Installed(" not in iss
    assert "LinkId=2124703" not in iss  # the WebView2 evergreen bootstrapper URL
    assert "EdgeUpdate" not in iss       # the WebView2 runtime registry detection


def test_pyinstaller_spec_bundles_own_chromium():
    # The frozen build must bundle PySide6 / Qt WebEngine (its own Chromium), and
    # must not reach for the Edge/WebView2 (winforms/pythonnet) backend.
    spec = (REPO / "packaging" / "pyinstaller" / "valkyrie.spec").read_text(encoding="utf-8")
    assert "PySide6" in spec and "QtWebEngine" in spec
    assert "edgechromium" not in spec and "pythonnet" not in spec


def test_installer_provisions_vcredist_runtime():
    # Qt WebEngine's Chromium links against the VC++ 2015-2022 runtime; the
    # installer detects and silently installs it (best-effort) on clean boxes.
    iss = (REPO / "packaging" / "inno" / "Valkyrie.iss").read_text(encoding="utf-8")
    assert "VCRedistInstalled" in iss and "vc_redist.x64.exe" in iss


def test_resource_path_finds_spa_in_frozen_layout(tmp_path, monkeypatch):
    """Regression guard: a frozen build bundles package resources under
    ``_MEIPASS/valkyrie/…`` (spec datas dst ``"valkyrie/web/app"``). resource_path
    must resolve the SPA there — resolving only ``_MEIPASS/web/app`` is what made
    the installed app report ``spa=MISSING`` and fail to draw its window."""
    from valkyrie.apps import _common

    (tmp_path / "valkyrie" / "web" / "app").mkdir(parents=True)
    (tmp_path / "valkyrie" / "web" / "app" / "index.html").write_text("<html>", encoding="utf-8")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    resolved = _common.resource_path("web", "app", "index.html")
    assert resolved.exists(), f"SPA not resolved in frozen layout: {resolved}"
    assert resolved == tmp_path / "valkyrie" / "web" / "app" / "index.html"


def test_ui_never_browser_fallback_when_frozen():
    # Guard the fix for "the installed app opened a browser": in a frozen build
    # the no-webview path must show a native dialog, not open a browser.
    ui = (REPO / "valkyrie" / "apps" / "ui.py").read_text(encoding="utf-8")
    assert "_handle_no_webview" in ui
    assert "is_frozen()" in ui and "_native_message" in ui
    assert "def selfcheck" in ui


def test_server_exposes_app_route():
    server = (REPO / "valkyrie" / "web" / "server.py").read_text(encoding="utf-8")
    assert '"/app"' in server and "_APP_DIR" in server
