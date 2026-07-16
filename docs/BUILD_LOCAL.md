# Build Valkyrie on your own PC (no GitHub, no waiting)

You don't have to push to GitHub, wait ~15 min for CI, and re-download a 224 MB
artifact every time. Build it locally in this folder.

## One-time setup

1. Install **Python 3.11** from <https://python.org> (tick "Add to PATH").
2. Open **PowerShell** in the Valkyrie folder.
3. If PowerShell blocks scripts, allow them for your user once:
   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   ```

The first build creates a `.venv` and installs the toolchain (a few minutes,
once). Inno Setup is auto-installed via `winget` if you build the full installer.

## Three speeds — pick what you need

| You changed… | Use | Time | Output |
|---|---|---|---|
| UI / layout / most code, just want to *see* it | `.\run-dev.ps1` | seconds | real app window from source |
| Anything, want the real packaged app to test | `.\build.ps1 -FreezeOnly -Run` | ~2–10 min | `dist\Valkyrie\Valkyrie.exe` |
| Want the real **install** experience / to share | `.\build.ps1` | ~10–15 min | `dist\ValkyrieSetup.exe` |

### Fastest — run from source
```powershell
.\run-dev.ps1
```
Renders the real desktop window with the real SPA off disk. Edit
`valkyrie\web\app\app.js` / `app.css`, close the window, run again. (Live data and
START/STOP need the service installed once — see below.)

### Build the app, skip the installer
```powershell
.\build.ps1 -FreezeOnly          # then run dist\Valkyrie\Valkyrie.exe
.\build.ps1 -FreezeOnly -Run     # build AND launch it
```
**You do not need to reinstall to test.** `dist\Valkyrie\Valkyrie.exe` is the real
packaged app — double-click it. Only build the full installer when you want to
test installing itself.

### Full installer
```powershell
.\build.ps1                      # -> dist\ValkyrieSetup.exe
.\build.ps1 -SkipDeps            # faster: skip the pip step after the first build
```

## Installing the service once (so START works in dev)

Protection runs as the `ValkyrieShield` Windows service. Install it once (elevated
PowerShell) from a frozen build and every source/dev run afterwards can drive it:
```powershell
# from an ADMIN PowerShell, after a build:
dist\Valkyrie\ValkyrieService.exe install
dist\Valkyrie\ValkyrieService.exe start
```
Now `run-dev.ps1` and `dist\Valkyrie\Valkyrie.exe` show live data and START/STOP
work. To remove it: `dist\Valkyrie\ValkyrieService.exe uninstall`.

## Getting the latest code into Cursor

The AI assistant's changes land on the branch **`claude/intelligent-darwin-d3ufda`**,
not always on `master`. To see new files (like `valkyrie/engine_main.py`):
```powershell
git fetch origin
git checkout claude/intelligent-darwin-d3ufda
git pull
```

## Troubleshooting

- **`python not found`** — install Python 3.11 and reopen PowerShell.
- **`iscc` / Inno Setup missing** — `winget install JRSoftware.InnoSetup`, or use
  `-FreezeOnly` and run `dist\Valkyrie\Valkyrie.exe` directly.
- **Freeze is slow** — the first PyInstaller run bundles Chromium (~200 MB); later
  runs reuse the cache and are faster. For UI-only tweaks, prefer `run-dev.ps1`.
- **`build.py --check`** prints exactly what's missing in your environment.
