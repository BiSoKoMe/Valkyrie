# ADR 0015 — Standard OS locations for data / logs / config

- **Status:** Accepted
- **Phase:** Packaging (professional Windows distribution) — foundation
- **Date:** 2026-07-13

## Context

Turning Valkyrie into an installed Windows product (`C:\Program Files\Valkyrie`)
exposes a hard requirement: **Program Files is read-only for normal users.** The
app currently writes its database, logs, learned intelligence, control token, and
user rules *next to the code* (`<repo>/data`, `<repo>/valkyrie_rules.yaml`). That
works from a source checkout but would fail (or silently lose data) for an
installed build, and is the #1 reason "a PyInstaller exe" is not a professional
application.

## Decision

Add `valkyrie/paths.py` as the single source of truth for directory resolution,
and have `config.py` derive its paths from it:

- **Installed (frozen exe):** writable state goes to the platform's standard
  per-application location — Windows `%PROGRAMDATA%\Valkyrie\{data,logs,config}`
  (all-users, so a Windows Service can share it), macOS
  `~/Library/Application Support/Valkyrie`, Linux `$XDG_DATA_HOME/valkyrie`.
  Read-only bundled assets (web UI, seed lists) are read from the PyInstaller
  bundle (`sys._MEIPASS`).
- **From source (not frozen):** the exact historical repo-tree layout is kept, so
  the developer workflow and the entire test suite are unchanged.
- **Overrides:** `VALKYRIE_DATA_DIR` / `VALKYRIE_LOG_DIR` / `VALKYRIE_CONFIG_DIR`
  win in any mode (tests, portable installs, air-gapped deployments).

The core logic is a pure function `resolve_dirs(system, frozen, src_base, environ)`
so the whole platform × frozen matrix is unit-testable on any OS.

## Change report

- **What changed:** new `valkyrie/paths.py`; `config.py` now derives `DATA_DIR`,
  `LOG_DIR`, `CONFIG_DIR`, `DB_PATH`, `RULES_PATH`, `LOG_PATH` from it.
- **Why:** an installed build must not write into read-only Program Files; this is
  the prerequisite for the installer to place a working, upgradable app.
- **Security impact:** positive — separates read-only code (Program Files, which
  the installer can lock down) from writable state (ProgramData), the correct
  Windows privilege posture. No secrets move into world-readable code dirs.
- **Performance impact:** none (resolved once at import).
- **Compatibility impact:** **none in source mode** — verified byte-for-byte:
  `DATA_DIR == <repo>/data`, `RULES_PATH == <repo>/valkyrie_rules.yaml`,
  `LOG_PATH == <repo>/data/valkyrie.log`, exactly as before. Only a *frozen*
  build relocates, which is the intended new behavior.
- **Risks:** low. A frozen build now reads/writes ProgramData; the installer must
  create it with appropriate ACLs (handled in the installer ADR). First run in a
  fresh install starts with empty user rules (the bundled default is an example,
  not user data) — acceptable and expected.
- **Tests added:** `tests/test_paths.py` — source-mode layout preserved; installed
  Windows/macOS/Linux locations; PROGRAMDATA fallback; XDG honoring; env
  overrides; config wiring. Full suite: 33 passed, 0 failed, 2 skipped.
- **Rollback plan:** revert the `config.py` block and delete `paths.py`; paths
  return to the repo tree. Clean `git revert`.

## Consequences

Valkyrie can now run correctly as an installed application. Subsequent packaging
ADRs (PyInstaller onedir + version info + windowed exe, the Inno Setup installer,
the service wrapper, and the updater) build on this: the installer lays down code
in Program Files and creates the ProgramData tree this module targets.
