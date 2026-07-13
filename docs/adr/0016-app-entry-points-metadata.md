# ADR 0016 — Desktop + service entry points, version metadata, app icon

- **Status:** Accepted (Windows build validated in CI, not in the Linux dev sandbox)
- **Phase:** Packaging (professional Windows distribution)
- **Date:** 2026-07-13

## Context

A professional Windows product is not "a console exe you run with flags." It has
a windowed application you launch from the Start Menu, a background service that
protects the machine from boot, and real file metadata (company, product,
version, icon) that Explorer, UAC, and Add/Remove Programs display. Valkyrie had
one console entry point (`run_valkyrie.py`) and no icon or version resource.

## Decision

- **`run_app.py` → Valkyrie.exe (windowed, no console):** opens the dashboard. If
  the background service is already serving it, just opens the browser; otherwise
  it starts the agent in-process and opens the UI once it is up. No console window.
- **`run_service.py` → ValkyrieService.exe:** wraps the agent in the Windows
  Service Control Manager via pywin32 (`install|start|stop|remove`), so DNS
  filtering / firewall / detection run from boot as LocalSystem. pywin32 is
  imported lazily so the module still imports (and is unit-checked) on Linux.
- **`packaging/version_info.txt`:** a PyInstaller version resource
  (CompanyName "Valkyrie Project", ProductName "Valkyrie", 0.2.0.0) embedded into
  both exes.
- **`packaging/valkyrie.ico`:** a generated multi-resolution icon (16–256 px) —
  a dark shield with a gold "V" — for the exes, shortcuts, and installer.

## Change report

- **What changed:** new `run_app.py`, `run_service.py`, `packaging/version_info.txt`,
  `packaging/valkyrie.ico` (+ preview). No existing module touched; the original
  `run_valkyrie.py` console entry remains for the existing one-file build.
- **Why:** provide the windowed-app + background-service + metadata foundation a
  polished installer assembles.
- **Security impact:** positive — the service model runs protection at boot
  before login (correct for a security tool), and signed metadata/icons make the
  binaries recognizable (reduces the "unknown publisher" friction that pushes
  users to bypass SmartScreen).
- **Performance impact:** none.
- **Compatibility impact:** none — additive. `python -m valkyrie` and the
  existing `run_valkyrie.py` build are unchanged.
- **Risks:** the service's clean-shutdown path is best-effort (the agent's own
  teardown runs on a daemon thread); acceptable for v1 and noted for the updater
  ADR. pywin32 packaging quirks are handled in the spec and validated by CI, not
  in this Linux sandbox.
- **Tests added:** import/compile checks for both entry points on Linux
  (pywin32-guarded); the Windows build itself is validated by the installer CI
  (ADR-0017). Full suite unaffected: 33 passed, 0 failed, 2 skipped.
- **Rollback plan:** delete the four new files; nothing references them outside
  the packaging spec.

## Consequences

The pieces a professional installer needs — a windowed app exe, a service exe,
version metadata, and an icon — now exist. ADR-0017 assembles them with
PyInstaller (onedir) and wraps the result in an Inno Setup installer built by one
command / one CI job into `ValkyrieSetup.exe`.
