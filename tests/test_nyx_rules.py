#!/usr/bin/env python3
"""Detection engine — rule kinds, dedupe, FP budgets, and content metadata.

The operational guarantees tested here matter more than any individual rule:

  * a rule that raises must not stop the engine (one bad plugin cannot blind
    the sensor),
  * a repeated detection must collapse (400 beacon alerts are one finding),
  * a rule that exceeds its false-positive budget must be suppressed and SAY so
    — silent suppression is a lie by omission,
  * every shipped rule must carry complete metadata, including the false
    positives its author could name.

Also a regression test for a dead rule condition: the autostart-key fragments
were written with backslashes while the matcher normalizes to forward slashes,
so the rule could never fire. It validated fine, it read fine, and it detected
nothing — which is exactly why content needs a corpus, not a review.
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
    from valkyrie.nyx.content import builtin_rules, coverage
    from valkyrie.nyx.graph import BehaviorGraph
    from valkyrie.nyx.pipeline import process_event
    from valkyrie.nyx.rules import (
        AncestryRule, DetectionEngine, RarityRule, SequenceRule, SequenceStage,
        SingleEventRule, ThresholdRule, STAGES,
    )
    from valkyrie.nyx.schema import (
        EV_DNS_QUERY, EV_FILE_WRITE, EV_NET_CONNECT, EV_PROCESS_START,
        EV_REGISTRY_SET, Event, ProcessRef,
    )

    T = 1_700_000_000.0
    print("\n=== NYX detection engine ===\n")

    def mk(**kw):
        base = dict(id="t.rule", title="T", description="d", severity="medium",
                    confidence=0.7, stage="execution", technique="T1000",
                    data_sources=(EV_PROCESS_START,), fp_notes="notes",
                    recommended=("do a thing",))
        base.update(kw)
        return base

    print("[1] Shipped content metadata is complete")
    g = BehaviorGraph()
    eng = DetectionEngine(g, builtin_rules())
    problems = eng.validate_all()
    _check("no metadata problems in the shipped pack", problems == [])
    if problems:
        for p in problems[:6]:
            print("      ", p)
    rules = builtin_rules()
    _check("every rule names its false positives",
           all(len(r.fp_notes) > 20 for r in rules))
    _check("every rule has a positive budget", all(r.budget > 0 for r in rules))
    _check("every rule maps to an ATT&CK tactic",
           all(r.stage in STAGES for r in rules))
    cov = coverage()
    _check("coverage is generated from metadata, not hand-written",
           sum(len(v) for v in cov.values()) == len(rules))
    covered = [s for s, v in cov.items() if v]
    print(f"       tactics covered: {len(covered)}/{len(STAGES)} "
          f"(gaps: {', '.join(s for s in STAGES if not cov.get(s)) or 'none'})")

    print("\n[2] Threshold rule counts distinct values in a window")
    g = BehaviorGraph()
    r = ThresholdRule(**mk(id="t.thresh", data_sources=(EV_DNS_QUERY,)),
                      match=lambda ev, gg: True, count=3, window=60.0,
                      group_by=lambda ev, gg: ev.host,
                      distinct_on=lambda ev: ev.target_str("domain"))
    eng = DetectionEngine(g, [r])
    fired = []
    for i in range(2):
        ev = Event(event_type=EV_DNS_QUERY, ts=T + i, host="h",
                   actor=ProcessRef(pid=1, name="a.exe", start_ts=T),
                   target={"domain": "same.example"})
        g.ingest(ev); fired += eng.evaluate(ev)
    _check("repeats of one value do not reach a distinct threshold", not fired)
    for i, d in enumerate(("b.example", "c.example")):
        ev = Event(event_type=EV_DNS_QUERY, ts=T + 10 + i, host="h",
                   actor=ProcessRef(pid=1, name="a.exe", start_ts=T),
                   target={"domain": d})
        g.ingest(ev); fired += eng.evaluate(ev)
    _check("three distinct values fire once", len(fired) == 1)
    _check("the reason states the observed count",
           bool(fired) and "3 distinct" in fired[0].reason)

    print("\n[3] Threshold respects the time window")
    g = BehaviorGraph()
    r = ThresholdRule(**mk(id="t.win", data_sources=(EV_DNS_QUERY,)),
                      match=lambda ev, gg: True, count=3, window=10.0,
                      group_by=lambda ev, gg: ev.host)
    eng = DetectionEngine(g, [r])
    hits = []
    for i in range(3):
        ev = Event(event_type=EV_DNS_QUERY, ts=T + i * 3600, host="h",
                   actor=ProcessRef(pid=1, name="a.exe", start_ts=T),
                   target={"domain": "x.example"})
        g.ingest(ev); hits += eng.evaluate(ev)
    _check("events spread across hours never reach a 10s threshold", not hits)

    print("\n[4] Sequence rule requires order, scope and a window")
    def seq_rule(window=300.0):
        return SequenceRule(
            **mk(id="t.seq", severity="high",
                 data_sources=(EV_PROCESS_START, EV_FILE_WRITE, EV_NET_CONNECT)),
            window=window,
            stages=(
                SequenceStage("write", lambda ev, gg: ev.event_type == EV_FILE_WRITE),
                SequenceStage("connect", lambda ev, gg: ev.event_type == EV_NET_CONNECT),
            ))

    def run(events, window=300.0):
        gg = BehaviorGraph()
        e = DetectionEngine(gg, [seq_rule(window)])
        out = []
        for ev in events:
            gg.ingest(ev)
            out += e.evaluate(ev)
        return out

    actor = ProcessRef(pid=9, name="a.exe", start_ts=T)
    write = Event(event_type=EV_FILE_WRITE, ts=T + 1, host="h", actor=actor,
                  target={"path": "/tmp/x"})
    conn = Event(event_type=EV_NET_CONNECT, ts=T + 2, host="h", actor=actor,
                 target={"ip": "1.2.3.4", "port": 443})
    conn_late = Event(event_type=EV_NET_CONNECT, ts=T + 9999, host="h", actor=actor,
                      target={"ip": "1.2.3.4", "port": 443})
    _check("in-order chain fires", len(run([write, conn])) == 1)
    _check("reverse order does not fire", len(run([conn, write])) == 0)
    _check("chain outside the window does not fire", len(run([write, conn_late])) == 0)
    out = run([write, conn])
    _check("evidence names both stages",
           bool(out) and {e.get("stage") for e in out[0].evidence} == {"write", "connect"})

    print("\n[5] Rarity rule refuses to fire during cold start")
    g = BehaviorGraph()
    r = RarityRule(**mk(id="t.rare", data_sources=(EV_DNS_QUERY,)),
                   entity_kind="domain",
                   entity_of=lambda ev: ev.target_str("domain"),
                   max_count=1, min_graph_age=900.0)
    eng = DetectionEngine(g, [r])
    early = Event(event_type=EV_DNS_QUERY, ts=T, host="h",
                  actor=ProcessRef(pid=1, name="a.exe", start_ts=T),
                  target={"domain": "brand-new.example"})
    g.ingest(early)
    _check("nothing fires in the first seconds of the agent's life",
           eng.evaluate(early) == [])
    late = Event(event_type=EV_DNS_QUERY, ts=T + 2000, host="h",
                 actor=ProcessRef(pid=1, name="a.exe", start_ts=T),
                 target={"domain": "still-new.example"})
    g.ingest(late)
    _check("a rare domain fires once the graph has history",
           len(eng.evaluate(late)) == 1)

    print("\n[6] Deduplication collapses a repeated detection")
    g = BehaviorGraph()
    r = SingleEventRule(**mk(id="t.dedupe", budget=1000,
                             data_sources=(EV_NET_CONNECT,)),
                        match=lambda ev, gg: True,
                        entity_of=lambda ev: "same-entity")
    eng = DetectionEngine(g, [r], dedupe_seconds=300.0)
    g.ingest(process_event(pid=1, name="a.exe", ts=T, host="h"))
    kept = []
    for i in range(50):
        # ONE process beaconing 50 times — the case dedupe exists for. Fifty
        # *different* processes would legitimately be fifty findings.
        ev = Event(event_type=EV_NET_CONNECT, ts=T + i, host="h",
                   actor=ProcessRef(pid=1, name="a.exe", start_ts=T),
                   target={"ip": "1.2.3.4", "port": 443})
        g.ingest(ev); kept += eng.evaluate(ev)
    _check("50 identical detections became 1 finding", len(kept) == 1)
    _check("the finding counted the suppressed repeats", kept[0].count == 50)
    _check("dedupe is reported in engine stats", eng.stats()["deduped"] == 49)

    print("\n[7] False-positive budget suppresses a noisy rule, visibly")
    g = BehaviorGraph()
    r = SingleEventRule(**mk(id="t.noisy", budget=5), match=lambda ev, gg: True,
                        entity_of=lambda ev: f"e{ev.actor.pid}")
    eng = DetectionEngine(g, [r], dedupe_seconds=0.0)
    produced = []
    for i in range(40):
        ev = process_event(pid=100 + i, name=f"p{i}.exe", ts=T + i, host="h")
        g.ingest(ev); produced += eng.evaluate(ev)
    _check("the rule stopped at its budget", len(produced) <= 5)
    _check("suppression is visible in health",
           eng.health["t.noisy"].over_budget is True)
    _check("suppression is reported in stats",
           "t.noisy" in eng.stats()["over_budget"])
    _check("the budget is per host, not global",
           len(eng._fires) == 1)
    eng.reset_budgets()
    _check("an operator can re-enable after tuning",
           eng.health["t.noisy"].over_budget is False)

    print("\n[8] A rule that raises is disabled, not fatal")
    g = BehaviorGraph()
    bad = SingleEventRule(**mk(id="t.bad"),
                          match=lambda ev, gg: 1 / 0)
    good = SingleEventRule(**mk(id="t.good"), match=lambda ev, gg: True)
    eng = DetectionEngine(g, [bad, good])
    ev = process_event(pid=1, name="a.exe", ts=T, host="h")
    g.ingest(ev)
    out = eng.evaluate(ev)
    ids = {f.rule_id for f in out}
    _check("the healthy rule still fired", "t.good" in ids)
    _check("the failure was reported, not swallowed", "nyx.engine" in ids)
    _check("the broken rule was disabled", bad.enabled is False)
    out2 = eng.evaluate(process_event(pid=2, name="b.exe", ts=T + 1, host="h"))
    _check("the engine keeps running afterwards",
           any(f.rule_id == "t.good" for f in out2))

    print("\n[9] Autostart-key matching actually matches (regression)")
    g = BehaviorGraph()
    eng = DetectionEngine(g, builtin_rules())
    ps = process_event(pid=1, name="powershell.exe",
                       path="C:/Windows/System32/powershell.exe", ts=T, host="h")
    g.ingest(ps)
    reg = Event(event_type=EV_REGISTRY_SET, ts=T + 1, host="h",
                actor=ProcessRef(pid=1, name="powershell.exe", start_ts=T),
                target={"key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        "value": "C:/Users/x/AppData/Roaming/a.exe"})
    g.ingest(reg)
    ids = {f.rule_id for f in eng.evaluate(reg)}
    _check("a Run-key write from a script host is detected",
           "nyx.persist.run_key" in ids)

    print("\n[10] Ancestry rule matches structure, not names alone")
    g = BehaviorGraph()
    eng = DetectionEngine(g, builtin_rules())
    g.ingest(process_event(pid=10, name="winword.exe", path="C:/O/winword.exe",
                           ts=T, host="h"))
    child = process_event(pid=11, name="cmd.exe",
                          path="C:/Windows/System32/cmd.exe", ppid=10,
                          parent_name="winword.exe", ts=T + 1, host="h")
    g.ingest(child)
    ids = {f.rule_id for f in eng.evaluate(child)}
    _check("Office → shell is detected", "nyx.exec.office_child_shell" in ids)

    g2 = BehaviorGraph()
    eng2 = DetectionEngine(g2, builtin_rules())
    g2.ingest(process_event(pid=20, name="explorer.exe", ts=T, host="h"))
    plain = process_event(pid=21, name="cmd.exe",
                          path="C:/Windows/System32/cmd.exe", ppid=20,
                          parent_name="explorer.exe", ts=T + 1, host="h")
    g2.ingest(plain)
    ids2 = {f.rule_id for f in eng2.evaluate(plain)}
    _check("the same shell from Explorer is NOT detected",
           "nyx.exec.office_child_shell" not in ids2)

    print("\n[11] Findings carry usable evidence")
    _check("every finding from a failing rule still carries the triggering event",
           all(bool(x.evidence) for x in out))
    g3 = BehaviorGraph()
    e3 = DetectionEngine(g3, builtin_rules())
    g3.ingest(process_event(pid=10, name="winword.exe", ts=T, host="h"))
    c3 = process_event(pid=11, name="cmd.exe",
                       path="C:/Windows/System32/cmd.exe", ppid=10,
                       parent_name="winword.exe", ts=T + 1, host="h")
    g3.ingest(c3)
    f = [x for x in e3.evaluate(c3) if x.rule_id == "nyx.exec.office_child_shell"]
    _check("evidence is present on a content finding", bool(f) and bool(f[0].evidence))
    _check("a finding records the lineage", bool(f) and "winword.exe" in f[0].ancestry)
    _check("a finding recommends analyst actions", bool(f) and bool(f[0].recommended))
    _check("a finding names its technique", bool(f) and f[0].technique.startswith("T1"))

    print("\n" + "=" * 52)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for x in _FAILURES:
            print(f"  - {x}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
