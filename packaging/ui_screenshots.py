#!/usr/bin/env python3
"""Capture screenshots of the Valkyrie desktop SPA for visual review.

Renders the shipped UI (``valkyrie/web/app``) in headless Chromium (mock bridge)
and writes PNGs to ``packaging/reports/ui/``. Used by CI to attach a visual
record of the app to every build, and handy locally to eyeball design changes:

    python packaging/ui_screenshots.py

Requires ``playwright`` + a Chromium binary; exits 0 with a note if unavailable
so it never fails a build.
"""

from __future__ import annotations

import functools
import glob
import http.server
import os
import sys
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP_DIR = REPO / "valkyrie" / "web" / "app"
OUT = REPO / "packaging" / "reports" / "ui"

SHOTS = [
    ("dashboard-protected.png", "?mock=1&on=1", 900),
    ("dashboard-off.png", "?mock=1", 900),
    ("page-activity.png", "?mock=1&on=1&page=activity", 500),
    ("page-privacy.png", "?mock=1&on=1&page=privacy", 500),
    ("page-applications.png", "?mock=1&on=1&page=applications", 500),
    ("page-network.png", "?mock=1&on=1&page=network", 500),
    ("page-settings.png", "?mock=1&on=1&page=settings", 500),
    ("intro-checks.png", "?mock=1&on=1&intro=1", 9000),
]


def _find_chromium():
    root = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/pw-browsers")
    for pat in ("chromium-*/chrome-linux/chrome", "chromium-*/chrome-win/chrome.exe"):
        hits = sorted(glob.glob(os.path.join(root, pat)))
        if hits:
            return hits[-1]
    return None


def main() -> int:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        print("playwright not installed; skipping screenshots")
        return 0

    OUT.mkdir(parents=True, exist_ok=True)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(APP_DIR))
    httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}/index.html"
    exe = _find_chromium()

    try:
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
            except Exception as exc:
                print(f"no launchable Chromium ({exc}); skipping screenshots")
                return 0
            page = browser.new_page(viewport={"width": 1200, "height": 780},
                                    device_scale_factor=2)
            for name, query, wait in SHOTS:
                try:
                    page.goto(base + query, wait_until="networkidle")
                    page.wait_for_timeout(wait)
                    page.screenshot(path=str(OUT / name))
                    print("wrote", OUT / name)
                except Exception as exc:
                    print(f"screenshot {name} failed: {exc}")
            browser.close()
    finally:
        httpd.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
