"""Tests for the bundled desktop SPA assets and their packaging.

The desktop UI is a set of static files under ``valkyrie/web/app`` that
``ValkyrieUI.exe`` renders in a native webview. These tests guard the two ways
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
    assert "ValkyrieUI.exe" in iss
    # And the shipped shortcut is the app, not a browser dashboard.
    assert "http://" not in iss


def test_server_exposes_app_route():
    server = (REPO / "valkyrie" / "web" / "server.py").read_text(encoding="utf-8")
    assert '"/app"' in server and "_APP_DIR" in server
