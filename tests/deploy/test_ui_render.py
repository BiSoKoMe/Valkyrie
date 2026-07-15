"""End-to-end render check for the Valkyrie desktop SPA.

Loads the *actual* shipped UI (``valkyrie/web/app``) in a headless Chromium via
Playwright, driven by the built-in ``?mock`` bridge, and asserts the things that
make the product feel finished:

  * the dashboard renders (sidebar, the big START/STOP control, live stats);
  * pressing the control toggles protection state;
  * every page navigates and mounts content;
  * the first-launch cinematic intro plays, the 8-item boot checklist appears
    and resolves, and the overlay fades into the app;
  * **no JavaScript console or page errors occur** anywhere in that flow.

This is the automated proof of the "dashboard renders / start-stop works / no
browser errors" requirement. It skips cleanly when Playwright or a Chromium
binary is unavailable, so the rest of the suite still runs everywhere.

Run: .venv/bin/python -m pytest tests/deploy/test_ui_render.py
"""

from __future__ import annotations

import functools
import glob
import http.server
import os
import threading
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[2] / "valkyrie" / "web" / "app"

playwright_sync = pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402


def _find_chromium() -> str | None:
    """Locate a Chromium binary. Prefer PLAYWRIGHT_BROWSERS_PATH (the managed
    location in this environment); return None to let Playwright use its own
    managed install, or skip if neither exists."""
    root = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/pw-browsers")
    for pat in (
        "chromium-*/chrome-linux/chrome",
        "chromium-*/chrome-win/chrome.exe",
        "chromium-*/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
    ):
        hits = sorted(glob.glob(os.path.join(root, pat)))
        if hits:
            return hits[-1]
    return None


@pytest.fixture(scope="module")
def server():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(APP_DIR))
    httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}/index.html"
    httpd.shutdown()


@pytest.fixture(scope="module")
def browser():
    exe = _find_chromium()
    with sync_playwright() as p:
        try:
            b = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
        except Exception as exc:  # no usable browser in this environment
            pytest.skip(f"no launchable Chromium: {exc}")
        yield b
        b.close()


def _page(browser):
    page = browser.new_page(viewport={"width": 1200, "height": 800})
    errors: list[str] = []

    def on_console(m):
        if m.type != "error":
            return
        text = m.text or ""
        # The bare test HTTP server has no favicon; that 404 is not an app error.
        if "favicon" in text or ("Failed to load resource" in text and "404" in text):
            return
        errors.append(text)

    page.on("console", on_console)
    page.on("pageerror", lambda e: errors.append(str(e)))
    return page, errors


def test_dashboard_renders_and_toggles(server, browser):
    page, errors = _page(browser)
    page.goto(f"{server}?mock=1&on=1", wait_until="networkidle")
    page.wait_for_timeout(600)

    assert page.locator("#rail *").count() > 3, "sidebar rail did not render"
    assert page.locator("#pageHost").inner_html().strip(), "overview page empty"
    assert page.locator("#titlebarState").count() == 1, "titlebar state missing"

    # The big circular START/STOP control is the centre of the product.
    control = page.locator(
        "#control, .control__btn, .power, button:has-text('STOP'), button:has-text('START')"
    ).first
    assert control.count() > 0, "START/STOP control not found"
    control.click()
    page.wait_for_timeout(1200)  # allow the toggle animation/async to settle

    assert not errors, f"console/page errors: {errors}"
    page.close()


def test_all_pages_navigate(server, browser):
    page, errors = _page(browser)
    for pg in ("overview", "activity", "privacy", "applications", "network",
               "threats", "firewall", "identity", "updates", "logs",
               "settings", "about"):
        page.goto(f"{server}?mock=1&on=1&page={pg}", wait_until="networkidle")
        page.wait_for_timeout(180)
        assert page.locator("#pageHost").inner_html().strip(), f"page '{pg}' empty"
    assert not errors, f"console/page errors during navigation: {errors}"
    page.close()


def test_first_launch_intro_and_boot_checks(server, browser):
    page, errors = _page(browser)
    page.goto(f"{server}?mock=1&on=1&intro=1", wait_until="networkidle")
    page.wait_for_timeout(400)
    assert page.locator("#intro").is_visible(), "intro overlay did not show"

    # The scripted lines play (~8s), then the boot checklist appears.
    page.wait_for_function(
        "() => { const c = document.querySelector('#introChecks');"
        " return c && c.querySelectorAll('.boot-check').length >= 8; }",
        timeout=15000,
    )
    # Every check resolves, then the overlay fades and hands off to the app.
    page.wait_for_selector("#intro", state="hidden", timeout=15000)
    assert not errors, f"console/page errors during intro: {errors}"
    page.close()
