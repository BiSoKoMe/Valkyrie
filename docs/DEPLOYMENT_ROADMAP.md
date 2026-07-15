# Valkyrie Deployment Roadmap

Turning the Valkyrie source tree into a commercial-grade Windows product that a
user installs from a single `ValkyrieSetup.exe`. This roadmap sequences the work
and tracks status. It implements the process in the product brief; the *why* of
each decision lives in the [ADRs](adr/README.md).

**Legend:** ✅ done · 🟡 in progress · ⬜ planned

> **Status (2026-07-15):** the Windows CI pipeline builds `ValkyrieSetup.exe`
> (48.87 MB) and passes the full install → service → upgrade → uninstall
> validation on `windows-latest` with **0 hard failures**. Phases 0–7 are
> complete; remaining items are release-only (Authenticode/MSI/Nuitka) and a
> VM-lab reboot matrix.

---

## Phase 0 — Analysis & design ✅

| Step | Deliverable | Status |
|------|-------------|--------|
| 1 | Analyse existing repository | ✅ (findings summarised in ADR-0017/0004) |
| 2 | Design deployment architecture | ✅ ADR-0017 |
| 3 | ADRs | ✅ ADR-0017…0005 |
| 4 | Implementation roadmap | ✅ this document |

**Key findings:** monolithic single-process engine + browser dashboard; mutable
data written into the repo/`Program Files`; manual Python+pip+NSSM install;
dashboard bound to `0.0.0.0`; signed-update *verification* present but no
*apply*; no Rust in-tree (the brief's "Rust accelerators" is aspirational — the
packaging layout reserves a `rust\` slot but requires nothing there).

## Phase 1 — Refactor into four components ✅ (foundation) / 🟡 (hardening)

| Item | Status | Where |
|------|--------|-------|
| OS-aware filesystem layout (ProgramData/LocalAppData) | ✅ | `valkyrie/platform_paths.py`; `config.py` wired; ADR-0020 |
| `apps/` entry points: service, ui, cli, updater | ✅ | `valkyrie/apps/` |
| Loopback IPC client | ✅ | `valkyrie/ipc.py`; ADR-0017 |
| ValkyrieCLI (status/scan/update/logs/doctor/diagnostics/quarantine/service) | ✅ | `valkyrie/apps/cli.py` |
| ValkyrieService host (reuses engine; loopback bind; SCM wrapper + recovery) | ✅ | `valkyrie/apps/service.py` |
| ValkyrieUI tray shell (engine-free) | ✅ | `valkyrie/apps/ui.py` |
| ValkyrieUpdater (verify + stage/promote/rollback) | ✅ | `valkyrie/apps/updater_app.py` |
| Bind control API to `127.0.0.1` in installed mode (was `0.0.0.0`) | 🟡 | service passes `--web-host 127.0.0.1`; default in `config.py` still `0.0.0.0` for dev — tighten in installed profile |
| Extract an embeddable `engine.run(config)` (retire argv injection) | ⬜ | tracked; current reuse via `__main__.main` is tested |
| Cooperative service shutdown signal into the engine loop | ⬜ | SCM stop currently ends the host; engine drain to be wired |

## Phase 2 — Package each component ✅

| Item | Status | Where |
|------|--------|-------|
| PyInstaller one-dir spec (4 exes, shared runtime, PyInstaller-6 API) | ✅ | `packaging/pyinstaller/valkyrie.spec` |
| Frozen entry scripts | ✅ | `packaging/pyinstaller/entry_*.py` |
| Branded icon + Windows version resource | ✅ | `packaging/assets/make_assets.py`, `valkyrie.ico`, `version_info.txt` |
| `pyproject.toml` console entry points | ✅ | `pyproject.toml` |
| Build orchestrator + env check | ✅ | `packaging/build.py` |
| Freeze on a Windows agent | ✅ automated | CI job `Freeze executables` + `smoke_test.ps1` |

## Phase 3 — Installer ✅

| Item | Status | Where |
|------|--------|-------|
| Inno Setup script → `ValkyrieSetup.exe` | ✅ | `packaging/inno/Valkyrie.iss` |
| ProgramData creation + ACLs, service register+recovery, logon UI, Start menu, Installed-Apps, stable AppId | ✅ | `Valkyrie.iss` |
| Compile with `iscc` on Windows | ✅ automated | CI job `Build installer` |
| Secondary MSI (WiX) for enterprise/Intune | ⬜ | ADR-0019 follow-up |

## Phase 4 — Automatic updates ✅ (core) / 🟡 (release wiring)

| Item | Status |
|------|--------|
| Signed manifest verify (Ed25519, fail-closed) | ✅ `valkyrie/updater.py` (tested) |
| Discover / compare / inert-without-channel | ✅ `updater_app.check/run` |
| Full apply: download → SHA-256 → stage → stop → promote → start → health → rollback | ✅ `updater_app.apply_update` (unit-tested with injected hooks) |
| Per-file delta manifest | ⬜ ADR-0021 follow-up |
| Release signing pipeline (inject real key, sign exes + setup) | ⬜ (protected/self-hosted runner) |

## Phase 5 — Validation ✅ (automated on real Windows) / 🟡 (VM lab)

Runs live in CI via `packaging/validate.ps1` on `windows-latest`:

| Step | Scenario | Status |
|------|----------|--------|
| 9 | Fresh silent install; layout, service, ProgramData, Start menu, Installed-Apps | ✅ |
| 10 | Upgrade / reinstall over existing install | ✅ |
| 11 | Rollback after failed update | ✅ logic unit-tested (`test_updater_app.py`) |
| 12 | Clean uninstall (service removed, Program Files gone, ProgramData preserved) | ✅ |
| — | Reboot → boot-start before login | ✅ structural (`sc qc` = AUTO_START) |
| — | Crash recovery restarts the service | ✅ structural (`sc qfailure` = RESTART) |
| — | Executables run Python-free (CLI/updater/service) | ✅ `smoke_test.ps1` + validate |
| — | Full reboot + multi-version upgrade→rollback in a VM lab | 🟡 beyond a single CI job |

## Phase 6 — Benchmarks ✅

`packaging/benchmark.ps1` measures on the runner; results upload as the `reports`
artifact and populate [PERFORMANCE.md](PERFORMANCE.md). First green build (run #2):
installer **48.87 MB**, install **3 s**, service startup **0.6 s**, service RSS
**25.6 MB**, CLI cold start **88 ms** — all inside target. Nuitka comparison still ⬜.

## Phase 7 — Windows integration ✅

| Facility | Status | Where |
|----------|--------|-------|
| Windows Service (SCM), dispatcher reports RUNNING | ✅ | `apps/service.py` |
| Boot-start (`start= auto`) + crash recovery (`sc failure`) | ✅ | `service.control`, installer |
| Event Log (pywin32 + file fallback) | ✅ | `valkyrie/winlog.py` |
| Installed Apps / uninstall registry | ✅ | `Valkyrie.iss` |
| Start menu + logon tray autostart | ✅ | `Valkyrie.iss` |
| Elevation only at install (UAC once) | ✅ | `Valkyrie.iss` |
| Task Scheduler | n/a | SCM boot-start + logon Run key cover startup; no scheduled task needed |

---

## What ships already-tested

Cross-platform, in the dev venv (CI additionally runs the full Windows build):

```
.venv/bin/python -m pytest tests/deploy/ -q        # 41 tests: paths, ipc, cli, updater apply/rollback, service wiring, winlog
.venv/bin/python tests/test_updater.py             # signed-update verification (existing)
.venv/bin/python packaging/build.py --check        # build-environment gate
.venv/bin/python -m valkyrie.apps.cli doctor        # live environment health
```

On Windows (locally or in CI): `packaging/{smoke_test,validate,benchmark}.ps1`.

## Security checklist (tracked, see ADRs)

- [x] Mutable data out of `Program Files`; ProgramData ACLs in installer.
- [x] Control API loopback + per-machine token + origin check (existing) reused as IPC.
- [x] Installed/portable mode forces the control API to `127.0.0.1` (`config.WEB_HOST`).
- [x] Updates fail-closed on signature/hash; download SHA-256 gated; rollback retained.
- [x] Windows Event Log integration for operational events.
- [ ] Authenticode-sign every `.exe` and `ValkyrieSetup.exe` (release pipeline, protected runner).
- [ ] DLL-hijack hardening review of the frozen search path.
