# Building `ValkyrieSetup.exe`

Valkyrie ships as a professional Windows installer. The end user downloads a
single `ValkyrieSetup.exe`, runs it, and gets Valkyrie in
`C:\Program Files\Valkyrie` with Start Menu / Desktop shortcuts, a background
service, an uninstaller, and an Add/Remove Programs entry. **No Python is
required on the user's machine.**

## Build it with one command (on Windows)

Prerequisites on the **build** machine only:

- Python 3.10+ (used to freeze the app; not shipped to users)
- [Inno Setup 6](https://jrsoftware.org/isdl.php) — `choco install innosetup -y`

Then, from the repository root:

```powershell
.\build_installer.ps1
```

This runs, end to end:

1. **PyInstaller** (`packaging/valkyrie_app.spec`) → `dist\Valkyrie\` containing
   `Valkyrie.exe` (windowed launcher), `ValkyrieService.exe` (Windows service),
   and `_internal\` (bundled Python runtime + assets). UPX is disabled to avoid
   antivirus false positives.
2. **Inno Setup** (`installer/valkyrie.iss`) → **`dist\ValkyrieSetup.exe`**.

Only application files are packaged — the spec's `Analysis` includes the
`valkyrie` package and its runtime assets, never the source tree, tests, docs,
git history, or virtualenvs.

## What gets installed

```
C:\Program Files\Valkyrie\        (read-only program files)
    Valkyrie.exe                  desktop launcher (opens the dashboard)
    ValkyrieService.exe           background service (DNS/firewall/EDR)
    valkyrie.ico
    drivers\   updater\
    _internal\                    bundled runtime

C:\ProgramData\Valkyrie\          (writable state — see valkyrie/paths.py)
    data\   logs\   config\
```

The installer requests Administrator rights (needed for Program Files + the
service), registers `Valkyrie` as an auto-start service, adds a firewall rule,
and creates shortcuts. Uninstalling stops and removes the service, deletes the
firewall rule, and removes program files — **user data in `ProgramData` is left
intact** so an upgrade or reinstall keeps history and rules.

## Continuous integration

`.github/workflows/build-installer.yml` builds `ValkyrieSetup.exe` on
`windows-latest` (PyInstaller cannot cross-compile) and uploads it as an
artifact; tag builds (`v*`) also attach it to the GitHub Release.

## Code signing (recommended before public distribution)

The build and installer are signing-ready. Provide a signing command and every
produced binary — the two exes and the installer — is Authenticode-signed:

```powershell
.\build_installer.ps1 -SignCmd "signtool sign /a /fd sha256 /tr http://timestamp.digicert.com /td sha256"
```

Signing is the single most effective step for a smooth SmartScreen/Defender
experience; unsigned installers show an "unknown publisher" warning.

## Developer workflow is unchanged

None of this affects running from source. `python -m valkyrie` and the existing
one-file `valkyrie.spec` build behave exactly as before.
