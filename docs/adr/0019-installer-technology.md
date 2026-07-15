# ADR-0019 — Installer technology

- **Status:** Accepted
- **Date:** 2026-07-14

## Context

The single downloaded file is `ValkyrieSetup.exe`. It must: install the frozen
build to `C:\Program Files\Valkyrie`; create and ACL the mutable
`C:\ProgramData\Valkyrie` tree (ADR-0020); register `ValkyrieService` with the
SCM as boot-start with crash recovery; add Start-menu entries and an "Installed
Apps" record; auto-start the tray UI at logon; and uninstall cleanly. It must run
elevated, be code-signable, and be scriptable in CI.

## Decision

**Use Inno Setup 6** (`packaging/inno/Valkyrie.iss`), compiled with `iscc`.

## Options considered

| Tool | Model | Strengths | Weaknesses | Fit for Valkyrie |
|------|-------|-----------|------------|------------------|
| **Inno Setup (chosen)** | Script → self-contained `.exe` | Mature, ubiquitous in commercial software; excellent service/registry/ACL/shortcut support; Pascal scripting for custom logic; small signed stub; trivial CI (`iscc`) | Not MSI (some enterprise fleets prefer MSI for GPO) | **Best overall** — produces exactly the "one .exe" UX with full control |
| WiX Toolset | Authoring → MSI | Native MSI → Group Policy/Intune deployment, transactional install/rollback, patch (`.msp`) story | Steep XML; verbose; slower to iterate; still usually wrapped in a bootstrapper `.exe` for prerequisites | Strong **enterprise/fleet** track — planned as a *second* artifact (see consequences), not the primary |
| NSIS | Script → `.exe` | Tiny, flexible | Lower-level; service/ACL handling is more manual and error-prone; weaker modern-UX defaults | Rejected — Inno gives the same output with less footgun |
| MSIX | Modern package | Store/Intune, clean sandboxed uninstall, auto-update framework | Sandbox/container model fights a security product that installs a system service, drivers, and firewall rules and needs broad system access; packaging kernel-level components is impractical | Rejected for the engine; possible later for the UI only |

The deciding factor: a security platform installs a **system service** with
**crash-recovery**, writes **outside its package** (ProgramData, firewall rules),
and may later ship a **driver**. Inno Setup does all of this directly and
produces the exact single-`.exe` experience, with the lowest authoring cost and
clean CI. WiX could do it too but at much higher authoring cost and with an MSI
that most home users don't need; MSIX's sandbox actively obstructs it.

## Decision detail

Key installer behaviours (all in `Valkyrie.iss`):
- `PrivilegesRequired=admin`, x64 only.
- `[Files]` deploys the whole `dist/Valkyrie` tree to `{autopf}\Valkyrie`.
- `[Dirs]` creates the ProgramData subtree with `admins-full service-modify`
  ACLs — mutable state is writable by the service account, not world-writable.
- `[Run]` calls `ValkyrieService.exe install` (which does `sc create` +
  `start=auto` + `sc failure` recovery) then `start`.
- `[Registry]`/`[Icons]` add the logon tray launch and Start-menu items.
- `[UninstallRun]` stops and deletes the service before files are removed;
  ProgramData is preserved by default (quarantine/logs/threat-intel are not
  silently destroyed).

## Consequences

- **Positive:** exactly the target UX (download → Next → Install → Finish →
  protected); full control of service/ACL/recovery; one-line CI build.
- **Negative / follow-up:** enterprises wanting GPO/Intune mass-deployment need
  an MSI. Planned as a **secondary** artifact via WiX wrapping the same
  `dist/Valkyrie` payload — tracked in the roadmap. The frozen build is
  installer-agnostic, so adding WiX later costs no rework of packaging.
- Code-signing (`signtool`) of every `.exe` **and** `ValkyrieSetup.exe` is a
  release-pipeline requirement (see security ADR / roadmap), not optional for
  security software — unsigned binaries trip SmartScreen and AV.
