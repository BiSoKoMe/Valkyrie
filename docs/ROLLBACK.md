# Rollback

Valkyrie can always return to the last known-good version. Rollback exists at two
levels: automatic (inside an update) and manual (operator-driven).

## Automatic rollback during an update

`ValkyrieUpdater.exe` retains the previous version tree and flips a `current`
pointer, so any failure after the swap is reversible without a re-download.
Trigger conditions (`valkyrie/apps/updater_app.py::apply_update`):

1. **Swap/boot failure** — if promoting the staged version or starting the
   service throws, the updater restores the previous version and restarts it.
2. **Health-check failure** — after the swap the updater pings the service's
   loopback control API with retry/backoff. If the new version does not come up
   healthy, it rolls back to the retained previous version and restarts.

Result surfaced to the caller as `ApplyResult(ok=False, rolled_back=True,
reason=…)`; `ValkyrieUpdater.exe` exits `13` and the machine is left running the
**old** version — never a broken one.

```
versions\
├── 0.2.0\            retained previous (rollback target)
├── 0.3.0\            promoted, failed health check
└── current  ->  0.2.0   (pointer restored)
```

### Guarantees (unit-tested)

`tests/deploy/test_updater_app.py` proves:

- a **bad artifact hash is refused before any swap** (nothing staged, service
  never stopped);
- a **failed health check rolls back** to the previous version and the `current`
  pointer resolves to it;
- staging is **idempotent** (a retried update starts from a clean staging dir);
- rollback with **no previous version returns false** (handled, not crashed).

## Manual rollback (installer level)

If a bad version was installed via `ValkyrieSetup.exe`, roll back by installing
the previous `ValkyrieSetup.exe` — the constant `AppId` makes it an in-place
downgrade of the code, and ProgramData (your data) is preserved. Keep the
prior installer alongside release artifacts for this reason.

For enterprise fleets, the previous signed package plus manifest can be applied
offline through the same verify → stage → promote path, pinning every device
back to the known-good version with one artifact.

## What is *not* rolled back

Data written by the newer version to `C:\ProgramData\Valkyrie` (new DB rows, new
quarantine entries) is intentionally preserved across a rollback — rolling back
the *code* should not destroy captured threats or logs. Engine schema changes are
designed to be backward-compatible by the existing `Store`; a rollback that would
require a destructive schema downgrade is out of scope for the automatic path and
is handled as a support operation.

## Recovery if the service itself won't start

Independently of updates, the SCM is configured (`sc failure`) to auto-restart
`ValkyrieService.exe` on unexpected termination (5s, 10s, then every 30s). If the
service is wedged, an operator can:

```
valkyrie service stop
valkyrie service start
valkyrie doctor           # environment + reachability checks
valkyrie diagnostics --json   # full support bundle
```
