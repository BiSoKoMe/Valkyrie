# Upgrading Valkyrie

Two upgrade paths, one shared guarantee: **protection is never left in a
half-updated state, and a bad update rolls back automatically.**

## Path A — installer upgrade (major/manual)

Run a newer `ValkyrieSetup.exe` (double-click or silent). Because the `AppId`
GUID is constant across versions:

1. Inno detects the existing install and upgrades **in place** (same directory).
2. `[Files]` are replaced with `ignoreversion` (every file overwritten).
3. `ValkyrieService.exe install` is re-run — idempotent; the service stays
   registered with `AUTO_START` + recovery.
4. **ProgramData is untouched** — database, quarantine, logs, threat intel, and
   `valkyrie_rules.yaml` (once user-edited) all survive.
5. The Installed-Apps entry updates its version in place (one row, not two).

Silent, for fleets:
`ValkyrieSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`.

Validated in CI by `packaging/validate.ps1` step 10 (reinstall/upgrade over an
existing install; service still registered afterward).

## Path B — background updater (routine/self-service)

`ValkyrieUpdater.exe` (or `valkyrie update`) applies signed updates without a
full reinstall. Pipeline (`valkyrie/apps/updater_app.py`, ADR-0021):

```
discover manifest  ->  Ed25519 verify (fail closed)  ->  version compare
   ->  download artifact  ->  SHA-256 verify  ->  stage to versions\<v>.staging
   ->  stop service  ->  atomic promote (retain previous)  ->  start service
   ->  health check  ->  (rollback on failure)
```

Commands:

```
valkyrie update --check                 # is a signed newer version available?
ValkyrieUpdater.exe --apply             # download, verify, apply (elevated)
ValkyrieUpdater.exe --apply --channel beta
```

Exit codes: `0` up-to-date/applied · `10` update available (check-only) · `11`
no channel configured · `12` verify/transport failure · `13` apply failed
(machine remains on the old version, rolled back if a swap had started).

### Safety properties

- **Fail closed.** No release key, a bad signature, a wrong hash, or an
  unreachable channel all → refuse. A broken channel is treated exactly like an
  untrusted one.
- **Atomic.** The live version pointer flips only after the new tree is fully
  staged; an interrupted download/stage never touches the running install.
- **Reversible.** The previous version directory is retained; a failed
  post-update health check triggers automatic rollback (see [ROLLBACK.md](ROLLBACK.md)).
- **Independent process.** The updater — not the service — performs the swap, so
  it can replace `ValkyrieService.exe` itself while the service is stopped.
- **Offline capable.** Because verification is decoupled from transport, a signed
  full package can be applied from local disk with no network (enterprise /
  air-gapped) using the identical path.

## Channels

Channels are configured in `valkyrie/apps/updater_app.py` (`UPDATE_CHANNELS`) and
are empty by default, so a from-source or self-hosted build is inert until an
operator points a channel at a signed manifest endpoint. `stable` is the default
channel; `beta` is available via `--channel beta`.

## Configuration & data compatibility

Config lives in `C:\ProgramData\Valkyrie` and is read by the engine on start, so
an upgrade picks up existing settings automatically. The SQLite store
(`valkyrie.db`) is opened by the same engine code across versions; schema
migrations, when needed, are handled by the engine's `Store` at startup (existing
behaviour — unchanged by the deployment layer).
