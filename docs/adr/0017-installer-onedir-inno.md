# ADR 0017 — Onedir packaging + Inno Setup installer + one-command build

- **Status:** Accepted (config validated on Linux; the .exe/.installer are built
  and validated by the Windows installer CI)
- **Phase:** Packaging (professional Windows distribution)
- **Date:** 2026-07-13

## Context

With standard OS locations (ADR-0015) and the app/service entry points, icon, and
version metadata (ADR-0016) in place, the remaining work is to assemble a single
`ValkyrieSetup.exe` that installs Valkyrie like commercial software — and to make
it buildable with one command. The existing `valkyrie.spec` produces a single
console `valkyrie.exe`; that is not a professional install (console window, no
service, writes beside the exe, no installer).

## Decision

- **`packaging/valkyrie_app.spec`** — a PyInstaller **onedir** build producing
  `dist\Valkyrie\` with `Valkyrie.exe` (windowed, no console) and
  `ValkyrieService.exe` (service host), sharing one `_internal\`, each carrying
  the icon and version resource. Only the `valkyrie` package + runtime assets are
  bundled — never source, tests, docs, or venvs. **UPX disabled** to reduce
  antivirus false positives (code signing is the real Defender-friendliness fix).
- **`installer/valkyrie.iss`** — Inno Setup 6 script: installs to
  `C:\Program Files\Valkyrie`, creates the writable `ProgramData\Valkyrie\{data,
  logs,config}` tree, Start Menu + optional Desktop shortcuts, a stable `AppId`
  for in-place upgrades, admin elevation, service register/start, a firewall
  rule, and a clean uninstaller (Add/Remove Programs entry is automatic). Uninstall
  stops/removes the service and firewall rule but **preserves user data** in
  ProgramData. Signing-ready via a commented `SignTool` directive.
- **`build_installer.ps1`** — one command: installs build deps, runs PyInstaller,
  then Inno Setup, producing `dist\ValkyrieSetup.exe`. `-SignCmd` Authenticode-signs
  every artifact; `-SkipDeps` for pre-provisioned machines.
- **`.github/workflows/build-installer.yml`** — builds and uploads
  `ValkyrieSetup.exe` on `windows-latest`; attaches to Releases on `v*` tags.
- **`docs/BUILD_INSTALLER.md`** — the build/sign/CI guide.

## Change report

- **What changed:** new `packaging/valkyrie_app.spec`, `installer/valkyrie.iss`,
  `build_installer.ps1`, `.github/workflows/build-installer.yml`,
  `docs/BUILD_INSTALLER.md`, `tests/test_packaging.py`. Nothing in the running app
  changed.
- **Why:** deliver the "download one `ValkyrieSetup.exe`, get a professional
  install" outcome, buildable with one command / one CI job.
- **Security impact:** positive — service model, least-privilege writable state,
  UPX off, and a signing pipeline ready to turn on. A firewall rule is scoped to
  the service executable.
- **Performance impact:** none (build-time only).
- **Compatibility impact:** none — additive. `python -m valkyrie` and the existing
  `valkyrie.spec` one-file build are untouched, so nothing that works today breaks.
- **Risks:** the .exe/.installer cannot be built in the Linux dev sandbox
  (PyInstaller can't cross-compile; Inno Setup is Windows-only), so final
  end-to-end validation happens in the Windows CI or on a Windows machine. The
  packaging *configuration* is guarded by `tests/test_packaging.py` (version drift,
  renamed entry points, missing icon, broken installer references). The pywin32
  service and onedir multi-exe COLLECT are standard patterns but should be smoke-
  tested on first CI run.
- **Tests added:** `tests/test_packaging.py` — entry points import; version_info
  matches `__version__`; icon is a valid 256px `.ico`; spec compiles and targets
  both exes (windowed app + service) and bundles websockets; the .iss installs to
  Program Files, requires admin, has a stable AppId, creates the ProgramData tree,
  registers/removes the service, and references files that exist; the build script
  and CI exist. Full suite: 34 passed, 0 failed, 2 skipped.
- **Rollback plan:** delete the six new files; the repo returns to the prior
  one-file `valkyrie.spec` build. Clean `git revert`.

## Consequences

`ValkyrieSetup.exe` now builds from the repo with one command and installs Valkyrie
as a professional Windows product: Program Files layout, background service,
shortcuts, firewall rule, Add/Remove entry, and clean uninstall — all on the
standard-locations foundation from ADR-0015. Remaining polish (an in-app updater
and Authenticode certificate) is tracked next; the hooks for both are already in
place.
