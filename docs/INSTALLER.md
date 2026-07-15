# Valkyrie installer

What `ValkyrieSetup.exe` does, and how it is validated. Source:
[`packaging/inno/Valkyrie.iss`](../packaging/inno/Valkyrie.iss) (Inno Setup 6,
chosen in [ADR-0019](adr/0019-installer-technology.md)).

## User experience

Download → double-click → **Next → Install → Finish** → protected. One elevation
prompt (UAC) because a security service must install to Program Files and
register with the Service Control Manager. Silent install is supported for
fleets: `ValkyrieSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`.

## What it installs

| Area | Action |
|------|--------|
| **Program Files** | `C:\Program Files\Valkyrie\` — the four exes + shared `_internal\` runtime + resources (read-only code) |
| **ProgramData** | `C:\ProgramData\Valkyrie\` with `config\`, `Logs\`, `cache\`, `Quarantine\`, `ThreatIntel\` — created and ACL'd (Administrators full; LocalSystem inherits full; users read) |
| **LocalAppData** | `%LOCALAPPDATA%\Valkyrie\` — created on first UI run for per-user settings |
| **Service** | `ValkyrieService.exe install` → `sc create` with `start= auto` and crash recovery (`sc failure … restart/5s/10s/30s`), then `start` |
| **Start menu** | Valkyrie, Valkyrie Dashboard, Uninstall Valkyrie |
| **Logon startup** | `HKCU\…\Run\Valkyrie` → `ValkyrieUI.exe` (tray at sign-in) |
| **Installed Apps** | uninstall entry (Inno writes the standard `Uninstall` registry key) with product icon |
| **Elevation** | `PrivilegesRequired=admin`; requested once, at launch |

Mutable data is deliberately **never** written under Program Files
([ADR-0020](adr/0020-filesystem-layout-and-data-relocation.md)).

## Uninstall

Removes the service (`stop` then `uninstall` before files are deleted), the
Program Files tree, Start-menu entries, the logon Run key, and the Installed-Apps
record. **ProgramData is preserved by default** so quarantine, logs, and threat
intel survive a reinstall — standard for security products. A "remove all data"
option can be added as a custom uninstall page if product policy requires it.

## Upgrade / reinstall

The `AppId` GUID is constant across versions, so installing a newer
`ValkyrieSetup.exe` upgrades in place: same install directory, same
Installed-Apps row, service re-registered, ProgramData untouched. See
[UPGRADE.md](UPGRADE.md).

## Validation (automated, on a real Windows runner)

`packaging/validate.ps1` runs in CI after every build and asserts:

- installer exits 0 (silent);
- all four exes land in Program Files; shared `_internal\` present;
- ProgramData subtree created;
- service registered with **`AUTO_START`** (this is what guarantees protection
  starts on every boot) and binPath → `ValkyrieService.exe`;
- **recovery actions** configured (`RESTART`);
- Installed-Apps registry entry present;
- Start-menu group present;
- `ValkyrieCLI.exe version|diagnostics` and `ValkyrieUpdater.exe --check` run
  Python-free;
- service reaches `RUNNING` (soft — safe mode, CI network-constrained);
- reinstall/upgrade over the existing install succeeds;
- uninstall removes the service and Program Files tree; ProgramData preserved.

It sets `VALKYRIE_SAFE_MODE=1` machine-wide first so the auto-started service
does **not** reconfigure the runner's DNS/firewall during validation
(`valkyrie/apps/service.py` honours it by adding `--no-dns --no-firewall
--no-unbound`). This flag has no effect on a normal installed deployment.

### What CI cannot do, and how it is covered instead

| Scenario | Coverage |
|----------|----------|
| Reboot survival | proven structurally: `sc qc` shows `AUTO_START` (Windows starts the service at boot, before login) |
| Crash auto-restart | `sc qfailure` shows `RESTART` actions; the SCM enforces them |
| Cross-version rollback | update stage/promote/rollback logic unit-tested (`tests/deploy/test_updater_app.py`); see [ROLLBACK.md](ROLLBACK.md) |
