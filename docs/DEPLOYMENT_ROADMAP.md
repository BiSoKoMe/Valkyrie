# Valkyrie Deployment Roadmap

Turning the Valkyrie source tree into a commercial-grade Windows product that a
user installs from a single `ValkyrieSetup.exe`. This roadmap sequences the work
and tracks status. It implements the process in the product brief; the *why* of
each decision lives in the [ADRs](adr/README.md).

**Legend:** ✅ done · 🟡 in progress · ⬜ planned

---

## Phase 0 — Analysis & design ✅

| Step | Deliverable | Status |
|------|-------------|--------|
| 1 | Analyse existing repository | ✅ (findings summarised in ADR-0001/0004) |
| 2 | Design deployment architecture | ✅ ADR-0001 |
| 3 | ADRs | ✅ ADR-0001…0005 |
| 4 | Implementation roadmap | ✅ this document |

**Key findings:** monolithic single-process engine + browser dashboard; mutable
data written into the repo/`Program Files`; manual Python+pip+NSSM install;
dashboard bound to `0.0.0.0`; signed-update *verification* present but no
*apply*; no Rust in-tree (the brief's "Rust accelerators" is aspirational — the
packaging layout reserves a `rust\` slot but requires nothing there).

## Phase 1 — Refactor into four components ✅ (foundation) / 🟡 (hardening)

| Item | Status | Where |
|------|--------|-------|
| OS-aware filesystem layout (ProgramData/LocalAppData) | ✅ | `valkyrie/platform_paths.py`; `config.py` wired; ADR-0004 |
| `apps/` entry points: service, ui, cli, updater | ✅ | `valkyrie/apps/` |
| Loopback IPC client | ✅ | `valkyrie/ipc.py`; ADR-0001 |
| ValkyrieCLI (status/scan/update/logs/doctor/diagnostics/quarantine/service) | ✅ | `valkyrie/apps/cli.py` |
| ValkyrieService host (reuses engine; loopback bind; SCM wrapper + recovery) | ✅ | `valkyrie/apps/service.py` |
| ValkyrieUI tray shell (engine-free) | ✅ | `valkyrie/apps/ui.py` |
| ValkyrieUpdater (verify + stage/promote/rollback) | ✅ | `valkyrie/apps/updater_app.py` |
| Bind control API to `127.0.0.1` in installed mode (was `0.0.0.0`) | 🟡 | service passes `--web-host 127.0.0.1`; default in `config.py` still `0.0.0.0` for dev — tighten in installed profile |
| Extract an embeddable `engine.run(config)` (retire argv injection) | ⬜ | tracked; current reuse via `__main__.main` is tested |
| Cooperative service shutdown signal into the engine loop | ⬜ | SCM stop currently ends the host; engine drain to be wired |

## Phase 2 — Package each component ✅ (authored) / ⬜ (built on Windows)

| Item | Status | Where |
|------|--------|-------|
| PyInstaller one-dir spec, four exes, shared runtime | ✅ authored | `packaging/pyinstaller/valkyrie.spec` |
| Frozen entry scripts | ✅ | `packaging/pyinstaller/entry_*.py` |
| `pyproject.toml` with console entry points | ✅ | `pyproject.toml` |
| Build orchestrator + env check | ✅ | `packaging/build.py` (`--check` passes; freeze needs Windows) |
| Actually freeze on a Windows agent | ⬜ | CI job; see Benchmarks below |

## Phase 3 — Installer ✅ (authored) / ⬜ (compiled)

| Item | Status | Where |
|------|--------|-------|
| Inno Setup script → `ValkyrieSetup.exe` | ✅ authored | `packaging/inno/Valkyrie.iss` |
| ProgramData creation + ACLs, service register+recovery, logon UI, Start menu | ✅ authored | `Valkyrie.iss` |
| Compile with `iscc` on Windows | ⬜ | CI job |
| Secondary MSI (WiX) for enterprise/Intune | ⬜ | ADR-0003 follow-up |

## Phase 4 — Automatic updates 🟡

| Item | Status |
|------|--------|
| Signed manifest verify (Ed25519, fail-closed) | ✅ `valkyrie/updater.py` (pre-existing, tested) |
| Discover/compare/inert-without-channel | ✅ `updater_app.check/run` |
| Stage / atomic promote / rollback bookkeeping | ✅ tested |
| Networked download + SHA-256 gate wired into apply | 🟡 helpers present; `--apply` orchestration to finish |
| Per-file delta manifest | ⬜ ADR-0005 follow-up |
| Release signing pipeline (inject real public key, sign exes + setup) | ⬜ |

## Phase 5 — Test every deployment scenario ⬜ (Windows VM matrix)

Cross-platform-safe unit/integration tests are **done** (see below). The
Windows-only scenario matrix is planned on a VM/CI agent:

| Step | Scenario | Status |
|------|----------|--------|
| 9 | Fresh install | ⬜ |
| 10 | Upgrade over existing install | ⬜ |
| 11 | Rollback after failed update | ⬜ (logic unit-tested) |
| 12 | Clean uninstall (service removed, ProgramData policy honoured) | ⬜ |
| — | Reboot → service boot-start before login; logon → tray auto-start | ⬜ |
| — | Crash recovery (`sc failure`) restarts the service | ⬜ |

## Phase 6 — Benchmarks ⬜

Produced by the Windows release job (freezing needs Windows). Targets and the
table live in ADR-0002 §Benchmark plan; results appended here:

| Metric | Target | Result |
|--------|--------|--------|
| Install size (`dist/Valkyrie`) | small vs. commercial agent | _pending Windows build_ |
| CLI cold start (median/20) | ≈ interpreter start | _pending_ |
| Service steady-state RSS | modest | _pending_ |
| Nuitka CLI comparison | inform ADR-0002 revisit | _pending_ |

---

## What ships already-tested in this increment

Runs on any platform in the dev venv:

```
.venv/bin/python -m pytest tests/deploy/ -q        # 30 tests: paths, ipc, cli, updater, service wiring
.venv/bin/python tests/test_updater.py             # signed-update verification (existing)
.venv/bin/python packaging/build.py --check        # build-environment gate
.venv/bin/python -m valkyrie.apps.cli doctor        # live environment health
```

## Security checklist (tracked, see ADRs)

- [x] Mutable data out of `Program Files`; ProgramData ACLs in installer.
- [x] Control API loopback + per-machine token + origin check (existing) reused as IPC.
- [x] Updates fail-closed on signature/hash; rollback retained.
- [ ] Authenticode-sign every `.exe` and `ValkyrieSetup.exe` (release pipeline).
- [ ] Installed-mode control API forced to `127.0.0.1` at the config default.
- [ ] DLL-hijack hardening review of the frozen search path.
