#!/usr/bin/env python3
"""BehaviorGraph — lineage, PID reuse, aggregation, bounded memory.

Three of these are regression tests for defects the detection benchmark found,
and they are the reason the benchmark exists:

  * A parent reference carrying only a PID (no start time) used to create a
    *phantom* parent node beside the real one, splitting one lineage into two
    clusters and silently halving every correlation built on it. Most collectors
    report only ppid, so this was the common case, not the edge case.
  * PID reuse must never merge two unrelated processes.
  * An event with no start time must resolve to the SAME identity the graph
    tracks. Only exec events carry a start time; file and network events from
    the same collector do not, so leaving their identity unresolved meant every
    rule grouping by process saw one bucket per event and the correlator gave
    every file finding its own chain instead of joining the lineage that caused
    it — correlation that silently never correlates.
  * Repeated relationships must aggregate, or a beaconing process exhausts memory.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def main() -> int:
    from valkyrie.nyx.graph import (
        BehaviorGraph, EDGE_CONNECTED, EDGE_RENAMED, EDGE_RESOLVED, ENT_DOMAIN,
    )
    from valkyrie.nyx.pipeline import process_event
    from valkyrie.nyx.schema import (
        EV_DNS_QUERY, EV_FILE_RENAME, EV_NET_CONNECT, EV_PROCESS_STOP,
        EV_PRIV_CHANGE, Event, ProcessRef, process_key,
    )

    T = 1_700_000_000.0
    print("\n=== NYX behavior graph ===\n")

    print("[1] Lineage from a ppid-only parent reference")
    # This is what every real collector emits: the child knows its ppid, not the
    # parent's start time. The graph must resolve through the live-PID table.
    g = BehaviorGraph()
    g.ingest(process_event(pid=300, name="explorer.exe", ts=T, host="h"))
    g.ingest(process_event(pid=400, name="powershell.exe", ppid=300,
                           parent_name="explorer.exe", ts=T + 1, host="h"))
    g.ingest(process_event(pid=500, name="whoami.exe", ppid=400,
                           parent_name="powershell.exe", ts=T + 2, host="h"))
    leaf = process_key("h", 500, T + 2)
    names = g.ancestor_names(leaf)
    _check("three-generation lineage reconstructed",
           names == ["explorer.exe", "powershell.exe", "whoami.exe"])
    _check("all three land in ONE lineage (no phantom parents)",
           g.root_of(leaf) == process_key("h", 300, T))
    _check("no extra nodes were invented", len(g) == 3)
    _check("has_ancestor finds a grandparent",
           g.has_ancestor(leaf, ["explorer.exe"]) is not None)
    _check("has_ancestor excludes the process itself",
           g.has_ancestor(leaf, ["whoami.exe"]) is None)

    print("\n[1b] Events without a start time resolve to the tracked identity")
    g = BehaviorGraph()
    g.ingest(process_event(pid=900, name="locker", ts=T, host="h"))
    tracked = process_key("h", 900, T)
    # Exactly what the eBPF collector emits for file and network activity: the
    # actor is identified by pid alone, because only exec carries a start time.
    for i in range(3):
        ev = Event(event_type=EV_FILE_RENAME, ts=T + i, host="h",
                   actor=ProcessRef(pid=900, name="locker"),
                   target={"path": f"/data/f{i}.locked"})
        node = g.ingest(ev)
        _check(f"rename {i} attributes to the tracked process",
               node.pkey == tracked)
        _check(f"rename {i} event now REPORTS that identity downstream",
               ev.pkey == tracked)
    _check("no phantom process was created", len(g) == 1)
    _check("all three renames landed on one node",
           len(g.process(tracked).edges(kind=EDGE_RENAMED)) == 3)
    _check("root_of resolves for such an event",
           g.root_of(tracked) == tracked)

    print("\n[2] PID reuse does not merge unrelated processes")
    g = BehaviorGraph()
    g.ingest(process_event(pid=777, name="first.exe", ts=T, host="h"))
    g.ingest(Event(event_type=EV_PROCESS_STOP, ts=T + 10, host="h",
                   actor=ProcessRef(pid=777, name="first.exe", start_ts=T)))
    g.ingest(process_event(pid=777, name="second.exe", ts=T + 20, host="h"))
    _check("reused PID creates a second, distinct process", len(g) == 2)
    first = g.process(process_key("h", 777, T))
    second = g.process(process_key("h", 777, T + 20))
    _check("the first process is retained and marked exited",
           first is not None and first.exited)
    _check("the second process is separate and live",
           second is not None and not second.exited and second.name == "second.exe")
    _check("their lineages do not merge", g.root_of(second.pkey) != first.pkey)

    print("\n[3] Edges aggregate instead of allocating")
    g = BehaviorGraph()
    g.ingest(process_event(pid=10, name="beacon.exe", ts=T, host="h"))
    for i in range(5000):
        g.ingest(Event(event_type=EV_NET_CONNECT, ts=T + i, host="h",
                       actor=ProcessRef(pid=10, name="beacon.exe", start_ts=T),
                       target={"ip": "203.0.113.5", "port": 443}))
    node = g.process(process_key("h", 10, T))
    edges = node.edges(kind=EDGE_CONNECTED)
    _check("5000 identical connections became one edge", len(edges) == 1)
    _check("the edge counted every occurrence", edges[0].count == 5000)
    _check("first and last timestamps span the activity",
           edges[0].first_ts == T and edges[0].last_ts == T + 4999)
    _check("total graph edge count stays at 1", g.stats()["edges"] == 1)

    print("\n[4] Lineage-wide edge queries (cross-process behavior)")
    g = BehaviorGraph()
    g.ingest(process_event(pid=1, name="winword.exe", ts=T, host="h"))
    g.ingest(process_event(pid=2, name="powershell.exe", ppid=1,
                           parent_name="winword.exe", ts=T + 1, host="h"))
    g.ingest(Event(event_type=EV_DNS_QUERY, ts=T + 2, host="h",
                   actor=ProcessRef(pid=2, name="powershell.exe", start_ts=T + 1),
                   target={"domain": "evil.example"}))
    root = process_key("h", 1, T)
    domains = [e.target for e in g.lineage_edges(root, kind=EDGE_RESOLVED)]
    _check("a child's lookup is visible from the lineage root",
           "evil.example" in domains)
    _check("descendants() walks down the tree",
           [n.name for n in g.descendants(root)] == ["powershell.exe"])

    print("\n[5] Rarity index")
    g = BehaviorGraph()
    g.ingest(process_event(pid=1, name="chrome.exe", ts=T, host="h"))
    for i in range(10):
        g.ingest(Event(event_type=EV_DNS_QUERY, ts=T + i, host="h",
                       actor=ProcessRef(pid=1, name="chrome.exe", start_ts=T),
                       target={"domain": "common.example"}))
    g.ingest(Event(event_type=EV_DNS_QUERY, ts=T + 50, host="h",
                   actor=ProcessRef(pid=1, name="chrome.exe", start_ts=T),
                   target={"domain": "once.example"}))
    _check("repeated domain is counted", g.seen_count(ENT_DOMAIN, "common.example") == 10)
    _check("common domain is not rare",
           not g.is_rare(ENT_DOMAIN, "common.example", max_count=2))
    _check("once-seen domain is rare", g.is_rare(ENT_DOMAIN, "once.example", max_count=2))
    _check("never-seen domain is rare", g.is_rare(ENT_DOMAIN, "unknown.example"))
    _check("first_seen is recorded", g.first_seen(ENT_DOMAIN, "common.example") == T)

    print("\n[6] Bounded memory")
    g = BehaviorGraph(max_processes=50, retention_seconds=1.0)
    for i in range(400):
        ts = T + i
        g.ingest(process_event(pid=1000 + i, name=f"p{i}.exe", ts=ts, host="h"))
        g.ingest(Event(event_type=EV_PROCESS_STOP, ts=ts + 0.5, host="h",
                       actor=ProcessRef(pid=1000 + i, name=f"p{i}.exe", start_ts=ts)))
    _check("process table stayed near its cap", len(g) <= 60)
    _check("eviction was counted honestly", g.stats()["evicted"] > 300)

    g = BehaviorGraph(max_edges_per_process=8)
    g.ingest(process_event(pid=1, name="noisy.exe", ts=T, host="h"))
    for i in range(200):
        g.ingest(Event(event_type=EV_DNS_QUERY, ts=T + i, host="h",
                       actor=ProcessRef(pid=1, name="noisy.exe", start_ts=T),
                       target={"domain": f"d{i}.example"}))
    _check("per-process edges are capped",
           len(g.process(process_key("h", 1, T))._edges) <= 8)

    print("\n[7] Live processes are never evicted")
    g = BehaviorGraph(max_processes=10, retention_seconds=1.0)
    g.ingest(process_event(pid=1, name="important.exe", ts=T, host="h"))
    for i in range(200):
        ts = T + 10 + i
        g.ingest(process_event(pid=2000 + i, name=f"p{i}.exe", ts=ts, host="h"))
        g.ingest(Event(event_type=EV_PROCESS_STOP, ts=ts + 0.1, host="h",
                       actor=ProcessRef(pid=2000 + i, name=f"p{i}.exe", start_ts=ts)))
    _check("the live process survived pressure",
           g.process(process_key("h", 1, T)) is not None)

    print("\n[8] Robustness")
    g = BehaviorGraph()
    g.ingest(process_event(pid=1, name="a.exe", ts=T, host="h"))
    node = g.process(process_key("h", 1, T))
    node.parent_pkey = node.pkey                       # self-referential cycle
    _check("a cyclic parent link does not hang ancestry",
           len(g.ancestry(node.pkey)) == 1)
    _check("unknown key returns an empty lineage", g.ancestry("nope") == [])
    g.ingest(Event(event_type=EV_PRIV_CHANGE, ts=T + 1, host="h",
                   actor=ProcessRef(pid=1, name="a.exe", start_ts=T, integrity="medium"),
                   target={"integrity": "system"}))
    _check("privilege change updates the node's integrity",
           g.process(process_key("h", 1, T)).ref.integrity == "system")

    print("\n" + "=" * 52)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
