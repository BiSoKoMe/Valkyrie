# ADR-0022 — Windows integration & CI build/validation pipeline

- **Status:** Accepted
- **Date:** 2026-07-15

## Context

ADRs 0001–0005 defined the architecture; this one covers making it *behave like a
native Windows product* and *producing + validating the artifact* given that no
Windows machine is available to the developer. Two problems:

1. **Native integration.** A commercial agent registers with the SCM as a
   boot-start service with crash recovery, logs to the Windows Event Log, appears
   in Installed Apps, starts its tray UI at logon, and requests elevation only
   when needed. These must actually work, not merely be configured.
2. **Buildability.** PyInstaller and Inno Setup are Windows-only and cannot
   cross-compile. A real `ValkyrieSetup.exe` therefore cannot be produced or
   tested from the Linux development environment.

## Decision

**Build and validate on GitHub Actions `windows-latest`**
(`.github/workflows/windows-build.yml`), and implement Windows integration
against real OS facilities so the same CI job proves it.

### Build/validation pipeline

Every push builds on real Windows: install deps → run the deployment unit tests →
generate assets → PyInstaller freeze → smoke-test the frozen exes → install Inno
Setup → compile `ValkyrieSetup.exe` → **install/validate/uninstall on the runner**
→ benchmark → upload the installer and reports as artifacts. This is the
canonical, reproducible build; the installer artifact is a genuine one.

### Windows integration decisions

| Facility | Decision | Where |
|----------|----------|-------|
| **Service model** | SCM service; SCM-launched binary takes **no args** and enters the control dispatcher, reporting `RUNNING` explicitly (else error 1053) | `apps/service.py` |
| **Boot start** | `sc create … start= auto` → starts before user login | `service.control("install")`, installer |
| **Crash recovery** | `sc failure … restart/5s/10s/30s` | same |
| **Event Log** | native Application-log events via `pywin32` with a rotating file-log fallback that works (and is tested) off Windows | `valkyrie/winlog.py` |
| **Installed Apps / uninstall** | Inno's standard `Uninstall` registry entry; stable `AppId` for one row across upgrades | `Valkyrie.iss` |
| **Logon startup** | per-user `HKCU\…\Run` → `ValkyrieUI.exe` | `Valkyrie.iss` |
| **Elevation** | `PrivilegesRequired=admin` — one UAC prompt at install; the unprivileged UI never elevates | `Valkyrie.iss` |
| **Non-destructive validation** | `VALKYRIE_SAFE_MODE=1` disables DNS/firewall/resolver subsystems so the auto-started service does not reconfigure the CI runner | `apps/service.py`, `validate.ps1` |

### What CI cannot do, and the substitute proof

- **Reboot survival** isn't testable in one job → proven structurally by
  asserting `sc qc` reports `AUTO_START` (the OS guarantee that boot-start
  services run before login).
- **Crash auto-restart** → asserted via `sc qfailure` showing `RESTART` actions;
  enforcement is the SCM's, not ours to re-verify.
- **Cross-version rollback** → the stage/promote/rollback logic is unit-tested;
  installer-level reinstall/upgrade is validated live.

## Options considered

| Option | Verdict |
|--------|---------|
| Build locally on Linux | **Impossible** — no cross-compile to Windows PE |
| Ask the user to build on their Windows box | Works but not reproducible/automatable; kept as a documented fallback (BUILD.md) |
| **GitHub Actions windows-latest (chosen)** | Real Windows, reproducible, validates the live lifecycle, needs no local Windows | Chosen |
| Self-hosted Windows runner | Better for signing secrets later; overkill now | Future (release signing) |
| Let the engine run unrestricted during CI validation | Risky — it would reconfigure the runner's DNS/firewall and could hang | Rejected → `VALKYRIE_SAFE_MODE` |

## Consequences

- **Positive:** a genuine, validated `ValkyrieSetup.exe` is produced on every
  push without any local Windows; native integration is proven on real Windows,
  not asserted on faith.
- **Negative / follow-up:** GitHub-hosted runners can't hold code-signing secrets
  safely for public forks — release signing moves to a protected/self-hosted
  runner (tracked in the roadmap). Full reboot and multi-version
  upgrade→rollback matrices need a VM lab beyond a single CI job.

## Validation

- `.github/workflows/windows-build.yml` — the pipeline itself.
- `packaging/{smoke_test,validate,benchmark}.ps1` — the executable proofs.
- `tests/deploy/test_winlog.py`, `test_service_wiring.py` — Event Log fallback and
  the SCM arg-routing/binPath correctness (no `run` arg, safe mode).
