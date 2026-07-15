# Building Valkyrie

How the Valkyrie source tree becomes `ValkyrieSetup.exe`. The *decisions* are in
[`adr/`](adr/README.md); this is the operational how-to.

> **Two build paths coexist** (see [ADR-0017](adr/0017-deployment-and-multiprocess-architecture.md)).
> This document covers the **four-exe installer** (`ValkyrieSetup.exe`) built via
> `packaging/` and `.github/workflows/windows-build.yml`. The separate,
> lightweight **single `Valkyrie.exe`** all-in-one build (ADR-0016) lives at the
> repo root (`valkyrie.spec`, `build_exe.ps1`, `.github/workflows/build-windows-exe.yml`)
> and is documented in [`BUILD_EXE.md`](BUILD_EXE.md).

## TL;DR

```powershell
# On Windows, from the repo root:
pip install -e ".[service,ui,win,package,dev]"
python packaging/assets/make_assets.py     # icon + version resource
python packaging/build.py --all             # freeze exes + build installer
# -> dist\ValkyrieSetup.exe
```

Or push to a `claude/**`, `master`, or `main` branch and let
`.github/workflows/windows-build.yml` build, validate, and upload
`ValkyrieSetup.exe` as an artifact — that is the canonical, reproducible build.

## Why the build must run on Windows

PyInstaller and Inno Setup emit **Windows PE binaries** and cannot cross-compile
from Linux/macOS. There is no way to produce a real `ValkyrieSetup.exe` off
Windows. The two supported build hosts are therefore:

1. **GitHub Actions `windows-latest`** (recommended) — no local Windows needed.
2. **A Windows 10/11 x64 machine** with the prerequisites below.

`python packaging/build.py --check` runs anywhere and reports exactly which
tools are missing; the freeze/installer steps require the Windows toolchain.

## Prerequisites (local Windows build)

| Tool | Why | Install |
|------|-----|---------|
| Python 3.10+ (3.11 recommended) | interpreter that gets frozen | python.org |
| project deps | engine + packaging | `pip install -e ".[service,ui,win,package,dev]"` |
| Inno Setup 6 (`iscc` on PATH) | compiles the installer | `choco install innosetup` |
| (release) `signtool` + cert | Authenticode signing | Windows SDK |

## Pipeline stages

`packaging/build.py` orchestrates everything; each stage is independently
runnable.

1. **Assets** — `python packaging/assets/make_assets.py` writes
   `packaging/assets/valkyrie.ico` (7-size icon) and `version_info.txt` (the
   Windows file-version resource embedded in every exe). Committed so builds are
   reproducible; re-run after a version bump.
2. **Freeze** — `python packaging/build.py --freeze` runs
   `pyinstaller packaging/pyinstaller/valkyrie.spec`, producing `dist/Valkyrie/`
   with the four exes sharing one `_internal/` runtime (ADR-0018). One
   `MERGE()`'d analysis = one CPython for all four binaries.
3. **Smoke test** — `pwsh packaging/smoke_test.ps1` launches each frozen exe and
   asserts it runs Python-free (catches missing hidden imports before packaging).
4. **Installer** — `python packaging/build.py --installer` runs
   `iscc /DAppVersion=<v> packaging/inno/Valkyrie.iss`, producing
   `dist/ValkyrieSetup.exe`.
5. **Validate** — `pwsh packaging/validate.ps1 -SetupExe dist/ValkyrieSetup.exe`
   installs, checks the whole lifecycle, and uninstalls (see
   [INSTALLER.md](INSTALLER.md)).
6. **Benchmark** — `pwsh packaging/benchmark.ps1 -SetupExe dist/ValkyrieSetup.exe`
   emits `packaging/reports/benchmark.{json,md}` ([PERFORMANCE.md](PERFORMANCE.md)).

## Output

```
dist/
├── Valkyrie/                 the frozen product (becomes C:\Program Files\Valkyrie)
│   ├── ValkyrieService.exe
│   ├── ValkyrieUI.exe
│   ├── ValkyrieCLI.exe
│   ├── ValkyrieUpdater.exe
│   ├── _internal/            shared CPython runtime + libraries
│   └── valkyrie/web/...       bundled resources
└── ValkyrieSetup.exe          the single downloadable installer
```

## Adding a dependency

If a new runtime dependency is **dynamically** imported (uvicorn/pystray-style),
add it to `hiddenimports` in `packaging/pyinstaller/valkyrie.spec`, or the frozen
build will `ModuleNotFoundError` at first launch. Statically-imported deps are
found automatically. The smoke test (stage 3) catches most of these in CI.

## Release signing

Between freeze and installer compile, sign each `dist/Valkyrie/*.exe`; sign
`dist/ValkyrieSetup.exe` after compile. Set the real Ed25519 update key
(`RELEASE_PUBLIC_KEY_HEX` in `valkyrie/updater.py`) at release time. Unsigned
security software trips SmartScreen and AV — signing is mandatory for release,
optional for internal/CI builds. See [ADR-0021](adr/0021-update-mechanism.md).
