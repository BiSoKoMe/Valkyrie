# Valkyrie — project memory for Claude Code

Read this first. It is the shared context for anyone (human or AI) working on
Valkyrie so a fresh session doesn't re-derive it or break what already works.

---

## What Valkyrie is

A **native Windows desktop security product** — a local host-based IPS + network
privacy engine (DNS sinkhole, IP firewall, behavioural + intelligence detection,
EDR, telemetry blocking) with a polished desktop app. The end user downloads and
runs **one file, `ValkyrieSetup.exe`** — no Python, no Git, no terminal, no
browser, no localhost. It should feel like Steam / Discord / Bitdefender.

The security engine is large (~10k+ lines) and **already works**. Our job is the
**packaging + deployment + desktop-UI layer on top**, never rewriting the engine.

### Golden rules (do not violate)
1. **Do NOT redesign, rewrite, or remove the existing security engine/architecture.**
   Only add the deployment/UI layer. Hardening (guarding a crash, catching a
   broader exception) is fine; re-architecting is not.
2. **The shipping product is the FOUR-EXE installer `ValkyrieSetup.exe`** (ADR-0017+),
   NOT the old single `valkyrie.exe`. See "Two builds" below — don't confuse them.
3. The desktop app **never** opens a browser, localhost, or shows a port. If the
   UI can't launch, it shows a **native dialog**, never a browser.
4. Everything mutable (logs, config, DB, quarantine) lives in **ProgramData /
   LocalAppData**, never in Program Files.

---

## Two builds — don't mix them up

| | Single-exe (OLD, master's legacy) | Four-exe installer (THIS is the product) |
|---|---|---|
| Entry | `run_valkyrie.py` | `packaging/pyinstaller/entry_*.py` |
| Output | `dist/valkyrie.exe` | `dist/ValkyrieSetup.exe` (+ `dist/Valkyrie/` one-dir) |
| Spec | `build-windows-exe.yml` | `packaging/pyinstaller/valkyrie.spec` |
| CI | `.github/workflows/build-windows-exe.yml` | `.github/workflows/windows-build.yml` |
| ADR | ADR-0016 | ADR-0017 … 0024 |

If you're building `dist/valkyrie.exe`, **you're building the wrong thing.** The
product is `ValkyrieSetup.exe`, produced by `build.ps1` (below).

---

## How to BUILD the setup (the important part)

On a Windows PC with Python 3.11 installed, from the repo root in PowerShell:

```powershell
.\build.ps1                    # full build  -> dist\ValkyrieSetup.exe
.\build.ps1 -FreezeOnly -Run   # app only, no installer, and launch it to test
.\build.ps1 -SkipDeps          # faster: skip pip install after the first build
.\run-dev.ps1                  # run the app from source in seconds (UI iteration)
```

- First run creates `.venv` and installs `pip install -e ".[service,ui,win,package,dev]"`
  (a few minutes, one time). Inno Setup auto-installs via `winget` if missing.
- Under the hood `build.ps1` calls `packaging/build.py --freeze` (PyInstaller with
  `valkyrie.spec`) then `--installer` (Inno Setup `iscc` with `packaging/inno/Valkyrie.iss`).
- **You do NOT need to reinstall to test.** After `-FreezeOnly`, run
  `dist\Valkyrie\Valkyrie.exe` directly — it's the real packaged app.
- Full guide: `docs/BUILD_LOCAL.md`.

The bundled installer is ~220 MB because it ships its own Chromium (Qt WebEngine).
That size is expected and correct (Discord/Slack are similar).

---

## Architecture (four processes, one shared runtime)

- **`ValkyrieService.exe`** — the Windows service that hosts the **engine**. The
  ONLY process that runs security logic. Entry: `valkyrie/apps/service.py`.
- **`Valkyrie.exe`** — the flagship desktop app (windowed). Renders an HTML/CSS/JS
  SPA in **bundled Chromium (Qt WebEngine via PySide6 + pywebview `qt` backend)** —
  NOT Microsoft WebView2 (ADR-0024). Entry: `valkyrie/apps/ui.py`. Contains **no
  engine**; it talks to the service over a loopback control API.
- **`ValkyrieCLI.exe`** — `valkyrie/apps/cli.py`.
- **`ValkyrieUpdater.exe`** — `valkyrie/apps/updater_app.py`.

Key modules:
- `valkyrie/engine_main.py` — **the engine orchestration root** (`main()`), the
  full DNS/firewall/EDR/etc. bring-up. `python -m valkyrie` runs it via the thin
  `valkyrie/__main__.py` shim. **See the landmine below — do NOT move this back
  into `__main__.py`.**
- `valkyrie/apps/service.py` — `run_engine()` imports `valkyrie.engine_main` and
  runs it in a guarded thread; SvcDoRun reports RUNNING to the SCM.
- `valkyrie/apps/ui_host.py` — `Bridge` (the JS↔Python API, `window.pywebview.api`)
  and `ServiceController` (start/stop/health).
- `valkyrie/ipc.py` — loopback HTTP control client (UI/CLI → service on 127.0.0.1:8090).
- `valkyrie/web/app/` — the SPA: `index.html`, `app.js`, `app.css`, `intro.js`, `mock.js`.
- `valkyrie/_winquiet.py` — hides child-process console windows on Windows.
- `valkyrie/platform_paths.py` — installed/dev/portable path layout.

---

## The desktop UI (SPA)

- **Design: Apple language, dark-dominant.** Mostly-black canvas, white content,
  a single interactive blue accent (`#0a84ff`), green = protected, red/amber for
  data only. SF Pro type with tight headlines, pill buttons, exactly ONE shadow
  (the product-shadow under the START/STOP control). All in `app.css`.
- **The Overview is a live dashboard**: a real sparkline drawn from the event
  stream + three headline metrics (blocked / threats stopped / allowed), a
  time-aware greeting, the big circular START/STOP control, module checklist.
- The SPA is driven purely by class names + `data-state`/`is-on` hooks, so
  **restyle via `app.css` without touching `app.js` logic.**
- Preview it: `.\run-dev.ps1`, or screenshots via `python packaging/ui_screenshots.py`
  (renders with `?mock=1` in headless Chromium; writes to `packaging/reports/ui/`).

---

## LANDMINES — bugs we already fixed; do not reintroduce

1. **Engine entry must NOT be named `__main__`.** PyInstaller silently drops a
   package submodule named `__main__` from a frozen build, which took the WHOLE
   engine with it → `ImportError: cannot import name '__main__' from 'valkyrie'`
   → the installed app had no engine and START never worked. Fixed by relocating
   to `valkyrie/engine_main.py`; `__main__.py` is a thin shim. The spec bundles
   the whole engine via `collect_submodules("valkyrie")`.
2. **A Windows service has no `sys.stdout` (it's `None`).** `engine_main.py` guards
   this with `_NullIO`; touching `sys.stdout.encoding` unguarded crashes the engine
   at import with `AttributeError: 'NoneType' object has no attribute 'encoding'`.
   Any new top-level console access must tolerate `stdout is None`.
3. **Optional subsystems must never crash bring-up.** DNS bind (catch `OSError`,
   not just `PermissionError`), firewall, and Unbound are wrapped so a failure
   degrades (logged via `_bringup_warn`) instead of killing the engine. CI runs in
   `VALKYRIE_SAFE_MODE` which disables exactly these three — so they're the usual
   suspects for "works in CI, dies on a real machine."
4. **START success = SCM RUNNING, not the control API answering.** The service
   reports RUNNING before the engine's loopback API binds (that's the last step,
   after slow network bring-up). `ui_host.snapshot()`: `protecting = running`,
   `connected/healthy = API answering`. Don't tie "protecting" back to the ping.
5. **Console-window flashing:** all child processes go through `_winquiet` which
   adds `CREATE_NO_WINDOW` (but not over `DETACHED_PROCESS` — they're mutually
   exclusive).
6. **`sc.exe` option/value pairs are SEPARATE argv tokens** (`"binPath="`, then the
   value), never one string.
7. **Tests are standalone scripts.** `tests/run_tests.py` runs each `test_*.py` as a
   subprocess and checks the exit code. New tests need a `main()` returning 0/1 and
   `if __name__ == "__main__": raise SystemExit(main())` — NOT bare pytest funcs.

---

## Testing

- Full suite (what CI runs): `python tests/run_tests.py`
- Deploy suite: `python -m pytest tests/deploy -q`
- **CI now gates on the engine actually starting**: `packaging/validate.ps1` installs
  the built `ValkyrieSetup.exe`, starts the service, and polls the control API — a
  dead engine fails the build and dumps `ProgramData\Valkyrie\Logs\valkyrie-events.log`.
- In the app, **Logs → System** shows the engine lifecycle + any crash reason
  (read straight off disk, works even when the engine is down).

---

## Current state / pending

- START works in the installed product as of the `engine_main` relocation +
  windowless-stdout fix. The four-exe build is green (`windows-build.yml`).
- **`master` is behind:** the two newest fixes (the windowless-stdout fix and the
  local build scripts) are on branch `claude/intelligent-darwin-d3ufda`, not yet
  merged to `master`. To have everything on `master`, merge that branch.
- The old single-exe workflow (`build-windows-exe.yml`) still exists for master's
  legacy `valkyrie.exe`; it is NOT the product.

## Working agreement
- Develop on branch `claude/intelligent-darwin-d3ufda`. Commit with clear messages.
  Keep engine changes minimal and additive. Build/verify with `build.ps1` before
  claiming something works.
