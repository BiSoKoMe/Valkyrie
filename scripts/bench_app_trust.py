#!/usr/bin/env python3
"""Micro-benchmark for the application trust engine (ADR-0015).

Measures the two paths that touch a live request:

  * ``observe()`` — runs on the Store writer thread, once per committed DNS
    decision. Must be cheap enough to keep up with the event stream.
  * ``tier()``   — runs on the DNS handler thread when APP_TRUST_ENFORCE is on,
    once per 'flagged' decision. Must be off the critical latency budget.

Both are pure in-memory dict operations under a lock, so the expectation is
sub-microsecond. Run:  python scripts/bench_app_trust.py
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from valkyrie.store import Store
from valkyrie.intelligence.app_trust import AppTrustEngine


def _bench(fn, n: int) -> float:
    """Return nanoseconds per call, averaged over n calls."""
    t0 = time.perf_counter()
    fn(n)
    return (time.perf_counter() - t0) / n * 1e9


def main() -> int:
    db = Path(tempfile.mktemp(suffix=".db"))
    store = Store(db_path=db)
    store.start()
    eng = AppTrustEngine(store)
    eng.start()

    N = 200_000
    apps = [f"proc{i}.exe" for i in range(500)]
    doms = [f"host{i}.example.com" for i in range(200)]

    def do_observe(n: int) -> None:
        for i in range(n):
            eng.observe(apps[i % 500], "allowed", doms[i % 200])

    def do_tier(n: int) -> None:
        for i in range(n):
            eng.tier(apps[i % 500])

    # Warm caches / build the app set first.
    do_observe(500)

    obs_ns = _bench(do_observe, N)
    tier_ns = _bench(do_tier, N)

    print(f"apps tracked        : {eng.count():,}")
    print(f"observe()  (writer) : {obs_ns:8.1f} ns/call  "
          f"({1e9 / obs_ns / 1e6:6.2f} M ops/s)")
    print(f"tier()     (handler): {tier_ns:8.1f} ns/call  "
          f"({1e9 / tier_ns / 1e6:6.2f} M ops/s)")

    flushed = eng.flush()
    print(f"flush()             : wrote {flushed:,} rows")

    eng.stop()
    store.stop()
    try:
        db.unlink()
    except OSError:
        pass

    # A generous ceiling so this doubles as a regression guard, not a flake.
    if obs_ns > 20_000 or tier_ns > 20_000:
        print("REGRESSION: per-call cost exceeded 20 µs")
        return 1
    print("OK — both paths well under budget.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
