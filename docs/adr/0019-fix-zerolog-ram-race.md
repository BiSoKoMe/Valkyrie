# ADR 0019 — Fix zero-log RAM store schema race (CI-only failure)

- **Status:** Accepted
- **Phase:** 0/1 (correctness — surfaced by CI)
- **Date:** 2026-07-13

## Context

The `Tests` CI workflow had been failing since it was introduced (ADR-0001) —
caught only because CI runs on different timing than local. The failing test was
`test_zero_log.py`:

```
sqlite3.OperationalError: no such table: events
  valkyrie/store.py, in _writer_loop -> flush() -> conn.executemany(INSERT, ...)
```

Root cause: zero-log mode uses a **shared-cache in-memory** SQLite database
(`file::memory:?cache=shared`), which SQLite destroys the instant its *last*
connection closes. `Store.start()` created the schema on one connection and the
writer thread later opened its own connection to INSERT. In the window between
the schema connection being reclaimed and the writer connection opening, no
connection was held, so the in-memory DB — and the `events` table — could vanish.
Local timing kept a connection alive by luck; CI timing did not.

This is a genuine latent concurrency bug, not a test artifact: any real zero-log
run could lose its store the same way.

## Decision

`Store` now holds a **keep-alive connection** open for its entire lifetime in RAM
mode: opened in `start()` *before* `_init_schema()`, closed in `stop()` *after*
the writer thread joins. While it is held, the shared in-memory DB can never drop,
so the schema and data created at startup persist for the writer and all readers.
On-disk mode is unaffected (no keep-alive needed).

## Change report

- **What changed:** `valkyrie/store.py` — a `_keepalive` connection in RAM mode
  (opened in `start()`, released in `stop()`).
- **Why:** eliminate the shared-cache-in-memory lifetime race that made CI red and
  could lose a live zero-log store.
- **Security impact:** positive for the privacy story — zero-log mode losing its
  in-RAM store would silently drop the security event history it is meant to keep
  in memory; the fix makes RAM mode reliable.
- **Performance impact:** negligible — one extra idle connection while in RAM mode.
- **Compatibility impact:** none — on-disk mode unchanged; RAM mode behaves the
  same, just reliably. Verified by the full suite + 25× stress runs (0 failures).
- **Risks:** none material. The keep-alive is closed last on shutdown so a final
  flush/read still sees a valid DB.
- **Tests added:** `tests/test_zero_log_race.py` — demonstrates the shared-cache
  drop hazard, proves the keep-alive keeps the schema visible from a fresh
  connection after GC, that events log/read correctly, that the keep-alive is
  released on stop, and that 15 rapid start/stop cycles never lose the table. Full
  suite: 36 passed, 0 failed, 2 skipped.
- **Rollback plan:** revert the `store.py` edits (remove `_keepalive`); the race
  returns. Clean `git revert`.

## Consequences

CI goes green, and — more importantly — the lesson is banked: the test suite must
be *run in CI*, not just locally, precisely because timing-dependent bugs like
this hide from a single machine. The keep-alive pattern is the standard fix for
shared-cache in-memory SQLite and is now documented in the store.
