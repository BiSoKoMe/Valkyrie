#!/usr/bin/env python3
"""Zero-log RAM store must not lose its schema (regression for a CI-only race).

A shared-cache in-memory SQLite DB ("file:...?mode=memory&cache=shared") is
destroyed the moment its last connection closes. The Store creates its schema on
one connection and writes on another (the writer thread); if no connection is
held in between, the DB — and the `events` table — can vanish, surfacing as
`sqlite3.OperationalError: no such table: events`. It reproduced only under CI
timing, never locally. The fix: Store holds a keep-alive connection for its whole
lifetime in RAM mode.
"""

from __future__ import annotations

import gc
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def main() -> int:
    from valkyrie.store import Store, DnsEvent

    print("\n=== zero-log RAM store lifetime ===\n")

    print("[1] The hazard: a shared in-memory DB dies with its last connection")
    uri = "file:vk_race_demo?mode=memory&cache=shared"
    c1 = sqlite3.connect(uri, uri=True)
    c1.execute("CREATE TABLE t(x)")
    c1.commit()
    c1.close()          # last connection closed -> shared DB destroyed
    gc.collect()
    c2 = sqlite3.connect(uri, uri=True)
    dropped = False
    try:
        c2.execute("SELECT * FROM t").fetchall()
    except sqlite3.OperationalError:
        dropped = True
    c2.close()
    _check("bare shared in-memory DB is dropped when last conn closes", dropped)

    print("\n[2] Store holds a keep-alive so the schema survives")
    ram = "file:vk_store_race?mode=memory&cache=shared"
    s = Store(ram_uri=ram)
    s.start()
    _check("keep-alive connection is held while running", s._keepalive is not None)
    gc.collect()        # reclaim any transient connections -> would drop the DB w/o keepalive
    conn = s.connection()
    names = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    conn.close()
    _check("a fresh connection still sees the 'events' table", "events" in names)

    s.log(DnsEvent.now(domain="ram-test.com", decision="allowed",
                       process_name="p", process_pid=1, process_path="",
                       reason="", suspicion=0.0, raw_category=""))
    deadline = time.monotonic() + 3
    seen = False
    while time.monotonic() < deadline and not seen:
        seen = any(e["domain"] == "ram-test.com" for e in s.recent_events(50))
        if not seen:
            time.sleep(0.05)
    _check("logged event is written and readable in RAM mode", seen)
    s.stop()
    _check("keep-alive released on stop()", s._keepalive is None)

    print("\n[3] Rapid start/stop cycles never lose the table")
    ok_cycles = 0
    for i in range(15):
        st = Store(ram_uri=f"file:vk_cycle_{i}?mode=memory&cache=shared")
        st.start()
        gc.collect()
        st.log(DnsEvent.now(domain=f"c{i}.com", decision="allowed",
                            process_name="p", process_pid=1, process_path="",
                            reason="", suspicion=0.0, raw_category=""))
        end = time.monotonic() + 2
        got = False
        while time.monotonic() < end and not got:
            got = any(e["domain"] == f"c{i}.com" for e in st.recent_events(10))
            if not got:
                time.sleep(0.02)
        st.stop()
        if got:
            ok_cycles += 1
    _check(f"all 15 start/log/read/stop cycles succeeded (got {ok_cycles})",
           ok_cycles == 15)

    print("\n" + "=" * 50)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
