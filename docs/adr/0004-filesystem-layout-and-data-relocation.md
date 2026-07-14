# ADR-0004 — Filesystem layout & data relocation

- **Status:** Accepted
- **Date:** 2026-07-14

## Context

`config.py` historically anchored everything to the repository:

```python
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"      # database, logs, quarantine, keys, backups...
```

That is correct for a developer checkout and **wrong** for an installed product.
Under `C:\Program Files\Valkyrie` the code tree is read-only for non-admins
(rightly), so a service writing its database, logs, quarantine, TLS CA key, and
MAC/telemetry backups there would fail or, worse, force the whole install to be
world-writable — a classic privilege-escalation footgun. Windows convention, and
every commercial peer, separates:

- **read-only code/resources** → `C:\Program Files\Valkyrie`
- **shared mutable machine state** → `C:\ProgramData\Valkyrie`
- **per-user settings** → `%LOCALAPPDATA%\Valkyrie`

## Decision

Introduce `valkyrie/platform_paths.py` as the single source of truth for
locations, and have `config.py` derive every path from it. It resolves one of
three modes automatically:

| Mode | Trigger | Code root | Mutable root |
|------|---------|-----------|--------------|
| **installed** | frozen (`sys.frozen`) or `VALKYRIE_HOME` set | `C:\Program Files\Valkyrie` | `C:\ProgramData\Valkyrie` + `%LOCALAPPDATA%\Valkyrie` |
| **dev** | source checkout (default) | repo root | repo `data/` (**unchanged** from before) |
| **portable** | `VALKYRIE_PORTABLE=1` | single tree | `<tree>/data`, `<tree>/user` |

Installed layout:

```
C:\Program Files\Valkyrie\        (read-only: code, signed exes, resources)
C:\ProgramData\Valkyrie\
  ├── config\        machine-wide config + valkyrie_rules.yaml (user-editable)
  ├── Logs\          service logs
  ├── cache\
  ├── Quarantine\    quarantined artifacts
  ├── ThreatIntel\   downloaded/blob threat intel
  └── valkyrie.db, control_token.txt, *_backup.json, keys...
%LOCALAPPDATA%\Valkyrie\          (per-user UI settings)
```

Every path is environment-overridable (`VALKYRIE_HOME`, `VALKYRIE_DATA`,
`VALKYRIE_USER_DATA`, `VALKYRIE_MODE`, `VALKYRIE_PORTABLE`) so the four exes, the
installer, and the tests can target a scratch tree without touching the real
machine.

## Backwards compatibility

The refactor is a strict superset. In dev mode `DATA_DIR` is still `repo/data`,
so the existing engine code, the standalone test suite, and developer runs behave
exactly as before — verified by re-running the existing tests. `RULES_PATH`
resolves in priority order (mutable copy → shipped default in code root →
mutable path to be created), so the repo-root `valkyrie_rules.yaml` is still
found in dev, and a fresh install reads the shipped default until the user edits
it (at which point the writable ProgramData copy wins).

The runtime **creates mutable directories but never the install root** — that is
owned by the installer. `Layout.ensure()` fails soft on a locked-down subtree so
a partially-restricted service account still starts and the component that
actually needs a directory raises a precise error at use time.

## Options considered

| Option | Verdict |
|--------|---------|
| Keep everything under `Program Files\Valkyrie\data` | **Rejected** — requires a world-writable install dir; breaks least-privilege; non-standard |
| ProgramData for shared + LocalAppData for per-user (**chosen**) | Matches Windows convention and every commercial peer; clean ACL story |
| Registry for config | Rejected for bulk/mutable data (DB, quarantine); registry is for small keyed settings, some of which the installer already uses |
| Hardcode absolute Windows paths in `config.py` | Rejected — breaks dev/tests/portable and off-Windows CI |

## Consequences

- **Positive:** least-privilege install; standard, backup-friendly locations;
  clean uninstall that can preserve user data; dev/test/CI unaffected; portable
  mode enabled for free.
- **Negative:** one indirection layer (`platform_paths`) that every path now flows
  through — mitigated by it being tiny, dependency-free, and directly tested
  (`tests/deploy/test_platform_paths.py`, incl. the invariant that no mutable dir
  lives under the install root).

## Validation

`tests/deploy/test_platform_paths.py` covers mode detection, env overrides,
per-mode layout, the "mutable never under install" invariant, `ensure()`
semantics, and caching.
