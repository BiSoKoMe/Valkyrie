# Valkyrie packaging

Everything needed to turn the Valkyrie source tree into a single, native
`ValkyrieSetup.exe`. The *decisions* behind this pipeline are in
[`../docs/adr`](../docs/adr/README.md); the sequencing is in
[`../docs/DEPLOYMENT_ROADMAP.md`](../docs/DEPLOYMENT_ROADMAP.md).

```
packaging/
├── build.py                 orchestrator (freeze + installer), env check
├── version.json             update-manifest template (per-channel, Ed25519-signed)
├── pyinstaller/
│   ├── valkyrie.spec        one build → 4 exes sharing one runtime
│   └── entry_*.py           thin frozen entry scripts (service/ui/cli/updater)
├── inno/
│   └── Valkyrie.iss         Inno Setup 6 script → ValkyrieSetup.exe
└── assets/                  icon (.ico), version_info.txt (optional, picked up if present)
```

## Prerequisites (Windows build host)

- Windows 10/11 x64
- Python 3.10+ (the same major.minor you ship)
- `pip install -e ".[service,ui,win,package,dev]"` from the repo root
- [Inno Setup 6](https://jrsoftware.org/isinfo.php) with `iscc` on `PATH`
- (release) `signtool` + code-signing certificate

Check the environment first — it names exactly what's missing and runs anywhere:

```
python packaging/build.py --check
```

## Build

```
# 1. Freeze the four executables into dist/Valkyrie
python packaging/build.py --freeze

# 2. Compile the installer -> Output/ValkyrieSetup.exe
python packaging/build.py --installer

# or both at once
python packaging/build.py --all
```

Under the hood:

```
pyinstaller packaging/pyinstaller/valkyrie.spec --noconfirm \
    --distpath dist --workpath build
iscc /DAppVersion=<version> packaging/inno/Valkyrie.iss
```

## Output layout (`dist/Valkyrie`, becomes `C:\Program Files\Valkyrie`)

```
ValkyrieService.exe     ValkyrieUI.exe     ValkyrieCLI.exe     ValkyrieUpdater.exe
_internal/              shared CPython runtime + libraries (the "runtime\")
valkyrie/web/app/       the native desktop UI bundle (HTML/CSS/JS) rendered by
                        ValkyrieUI.exe in a webview (ADR-0023)
resources...            dashboards, default rules, blocklists
```

Mutable state is **not** here — it lives in `C:\ProgramData\Valkyrie` and
`%LOCALAPPDATA%\Valkyrie`, created and ACL'd by the installer (ADR-0020).

## Release signing (required for a security product)

Between freeze and installer compile, Authenticode-sign each `.exe`; sign
`ValkyrieSetup.exe` after compile. Unsigned binaries trip SmartScreen/AV.

```
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 ^
  dist\Valkyrie\Valkyrie*.exe
```

Set the real Ed25519 release public key (`RELEASE_PUBLIC_KEY_HEX` in
`valkyrie/updater.py`) at release time; the private key stays offline with the
signer. See ADR-0021.

## Notes

- Freezing produces Windows PE binaries and therefore must run on Windows; the
  spec/`.iss`/scripts are authored to run there. `build.py --check` is the
  cross-platform gate used in CI before the Windows job runs.
- New dynamically-imported dependencies must be added to `hiddenimports` in
  `valkyrie.spec` (a missing one fails at first launch of the frozen build).
