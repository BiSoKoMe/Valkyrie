# ADR-0023 — Native desktop application shell & zero-friction lifecycle

- **Status:** Accepted
- **Date:** 2026-07-15

## Context

ADR-0017 split the product into four executables and made
`ValkyrieUI.exe` the process the user sees. Its first implementation was a
system-tray icon that opened the dashboard **in the default web browser**. That
shipped the engine and the deployment plumbing, but the *experience* was not
that of a commercial security product:

- the "app" was a browser tab pointed at `http://localhost:8090` — the user saw
  Python, a localhost URL, and browser chrome;
- protection only actually ran once the engine was started, and there was no
  in-app affordance to start it — the historical flow still leaned on
  `start_valkyrie.bat`;
- there was no first-run identity, no home control, and nothing animated.

The goal of this ADR is to make Valkyrie **feel like software built by Apple /
Linear / Proton** — install, open, already protecting — **without touching the
security engine or the loopback control API** (ADR-0017) that the UI talks to.

Two hard questions:

1. **What renders the UI?** It must look native (frameless, custom-chromed,
   glass/blur, 60fps motion), ship offline, and be cheap to build to a premium
   standard.
2. **How does the UI make protection "just be on"?** The unelevated desktop
   process must be able to start the LocalSystem service and confirm it is
   healthy, with no batch file, no PowerShell, and no UAC prompt in the normal
   case.

## Decision

### 1. Render the UI as a bundled web app inside a native OS webview (pywebview)

`ValkyrieUI.exe` hosts a single-page HTML/CSS/JS application
(`valkyrie/web/app/`) inside a **native OS webview** — Edge WebView2 on Windows,
via **pywebview** — presented as a **frameless, custom-chromed** desktop window.

Rationale:

- **Premium visuals, cheaply.** A design language of black/graphite, glass,
  depth, thin type and physics-based motion is far more attainable (and far
  smaller) in modern CSS than in a native widget toolkit (Qt/WinUI). WebView2 is
  Chromium, so `backdrop-filter`, transforms and `requestAnimationFrame` hold
  60fps.
- **No new engine coupling.** The page is pure presentation. Every figure and
  action goes through a thin Python **bridge** (`ui_host.Bridge`, exposed as
  `window.pywebview.api`) which proxies the *existing* loopback control API. The
  UI/engine boundary from ADR-0017 is unchanged; the bridge is server-to-server,
  so the page never fights cross-origin CORS.
- **Total, tested degradation.** If the webview toolkit is unavailable (a
  minimal dev box, headless CI, non-Windows), the shell opens the **same** SPA
  in the browser, served same-origin by the engine at `/app`. The visual product
  is identical in both hosts, and the entry point runs everywhere.

Rejected alternatives:

- **Qt / PySide, WinUI 3, Flutter, Tauri, Electron.** Qt/WinUI make this
  aesthetic slow to build and (Qt) heavy to bundle; Tauri/Electron add a second
  runtime and toolchain to a Python product for no benefit the WebView2 host
  doesn't already give us. pywebview reuses the OS's WebView2 with a few hundred
  KB of Python.
- **Keep opening the browser.** Rejected — browser chrome and a localhost URL are
  exactly the "it's a dev tool" tells this ADR exists to remove. (Retained only
  as the fallback.)

### 2. Zero-friction lifecycle: the UI drives the service and waits for *health*

`ui_host.ServiceController` is the state machine behind the home **START/STOP**
control:

- **Detect.** `snapshot()` combines the SCM state
  (`service_manager.get_service_status`) with a control-API `ping()`. The signal
  the UI binds to is **`protecting`** — the engine is *answering*, not merely
  registered.
- **Start & wait.** `ensure_running()` starts the service (reusing the same
  `sc`-based `service.control` the installer/CLI use) and polls until the SCM
  says `RUNNING` **and** the control API answers, or a timeout. It returns a
  precise reason (`already_running` / `started` / `not_installed` /
  `permission_denied` / `timeout`) so the UI can celebrate or *guide* — it never
  fails silently and never asks the user to run a script.
- **Reconcile.** A ~1 Hz live loop reconciles the control's visual state with
  reality, so protection toggled from the tray, the CLI, or another session is
  reflected in the window.

### 3. Grant the interactive user start/stop rights on the service (no UAC)

For the START/STOP button to work from the *unelevated* UI without a UAC prompt
on every toggle, the installer's service registration
(`service.control("install")`) now applies a security descriptor granting the
**Interactive** user (`IU`) `SERVICE_START | SERVICE_STOP` on **this one
service**, on top of the default LocalSystem/Administrators access
(`sc sdset`, see `_SERVICE_SDDL_WITH_USER_CONTROL`). This mirrors how commercial
security products expose a tray toggle. It is best-effort: if it fails the UI
falls back to reporting `permission_denied` and guiding the user, so protection
correctness never depends on it.

### 4. First launch: introduce, then transition; logon: tray only

- **First launch only** (a per-user flag under `%LOCALAPPDATA%`), the app plays a
  ~6–8s cinematic introduction (particle field, mark glow-in, sequenced thin
  typography) that is skippable and then dissolves into the app — one fluid
  transition, no loading screen.
- **At logon**, the service (auto-start, ADR-0017) is already protecting. The
  installer's Run key launches the UI **`--tray`**: the tray icon appears,
  protection is already on, and the window opens only when the user asks. The
  window's close button hides to tray — closing never stops protection.

## Consequences

- The user never sees Python, PowerShell, a batch file, a localhost URL, or a
  browser. Install → open → already protecting, with one elegant control.
- The engine, its API, and the deployment split (ADR-0017–0022) are untouched.
  The UI is additive: a bundle of static files, a bridge module, and a lifecycle
  module — all unit-tested headlessly (`tests/deploy/test_ui_host.py`,
  `test_ui_assets.py`).
- **New runtime dependency:** pywebview (+ the WebView2 runtime, which is present
  by default on Windows 11 and installable on Windows 10). It is an optional
  extra; its absence degrades to the browser rather than breaking the UI.
- The PyInstaller spec ships `valkyrie/web/app/**` and collects the `webview`
  backend; the Inno installer applies the service ACL and wires the two launch
  modes. Both are covered by the Windows CI build/validation job (ADR-0022).

## Verification

The visual product was rendered and inspected headlessly with the bundled
Chromium (the same engine as WebView2) across every screen and both protection
states, using a dev-only mock bridge (`app/mock.js`, active only under `?mock=`).
Lifecycle branches and safe degradation are covered by the deployment unit
tests.
