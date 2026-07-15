# ADR-0024 — Bundle our own Chromium for the desktop window (no WebView2)

- **Status:** Accepted
- **Date:** 2026-07-15
- **Supersedes:** the WebView2 rendering decision in [ADR-0023](0023-desktop-application-shell.md)

## Context

The desktop app (`Valkyrie.exe`) renders an HTML/CSS/JS SPA in a native window.
ADR-0023 rendered it with **Microsoft Edge WebView2**, the system's shared Edge
runtime. Two problems surfaced in the field:

1. **Dependency on Microsoft.** WebView2 is a Microsoft runtime that must be
   present (or installed) on the machine. When it errored, it showed *Edge's* own
   "File not found / ERR_FILE_NOT_FOUND" page — which made Valkyrie look like it
   was "just opening Edge," the opposite of an independent product.
2. **The product should own its stack.** Every comparable app —
   Steam (CEF), Discord/Slack/VS Code (Electron), Spotify (CEF) — **bundles its
   own Chromium** so it depends on nothing from the OS vendor and controls the
   exact engine version. Valkyrie should do the same.

## Decision

**Render the window in Valkyrie's own bundled Chromium via Qt WebEngine**, and
never touch Edge/WebView2.

- **Engine:** Qt WebEngine (Chromium), shipped inside the install via **PySide6**.
- **Host:** keep **pywebview** as the window/host abstraction, pinned to its
  `qt` backend (`webview.start(gui="qt")`, `QT_API=pyside6`). This keeps the
  **entire existing SPA and the JS↔Python bridge** (`window.pywebview.api`)
  unchanged — only the renderer underneath changes.
- **Loading:** the SPA is served over a **private loopback HTTP origin** the UI
  process starts on an ephemeral `127.0.0.1` port, not a `file://` URL. (A
  `file://` URL with a query string can be mis-parsed by Chromium as a literal
  filename → the "File not found" we saw; HTTP avoids every such quirk. The JS
  bridge still provides all data/actions, so the static server 404ing `/api/*`
  is harmless.)
- **Installer:** **removes** all WebView2 detection/download. Keeps only the VC++
  2015-2022 redistributable (the standard C++ runtime Qt's Chromium links
  against — not a browser engine).

## Options considered

| Option | Independent of MS? | Keeps the SPA? | Install size | Effort | Verdict |
|--------|--------------------|----------------|--------------|--------|---------|
| WebView2 (ADR-0023) | **No** — Microsoft runtime | yes | ~50 MB | — | superseded |
| **Bundled Chromium via Qt WebEngine + pywebview `qt` (chosen)** | **Yes** | **yes, unchanged** | ~200 MB | low (swap the backend) | **Chosen** |
| CEF (cefpython3) | yes | yes | ~120 MB | — | rejected — cefpython3 is stuck on Python ≤3.9 / old Chromium |
| Electron / Tauri | yes | rewrite in JS/Rust | 100-200 MB | very high | rejected — wrong ecosystem for a Python backend |
| Native Qt widgets (no browser) | yes | **no — full UI rewrite** | ~80 MB | very high | rejected — discards the finished design |

## Consequences

**Positive**
- Valkyrie depends on **nothing from Microsoft** for its UI — self-contained like
  Steam/Discord. The window can never show an Edge error page.
- The SPA and bridge are untouched (no UI rewrite).
- Loopback-HTTP loading removes the whole class of `file://` path/query failures.

**Negative / trade-offs**
- Installer grows from ~50 MB to ~200 MB (bundled Chromium). Accepted — this is
  normal for the class (Discord ~150 MB, Slack ~200 MB).
- PyInstaller must bundle Qt WebEngine fully (`QtWebEngineProcess`, the Chromium
  blob, ICU, locales); the spec uses `collect_all('PySide6')` for exactly this.

## Validation

- `valkyrie/apps/ui.py::selfcheck` reports `chromium=ok engine=qtwebengine(bundled)`;
  the frozen smoke test gates the build on it.
- Direct Qt WebEngine load of the SPA returns `loadFinished = True` with all
  assets served; the SPA's visual render + START/STOP + intro are covered by the
  Chromium render test (`tests/deploy/test_ui_render.py`).
- `tests/deploy/test_ui_assets.py` asserts the installer no longer detects or
  downloads WebView2 and the spec bundles PySide6/Qt WebEngine.
