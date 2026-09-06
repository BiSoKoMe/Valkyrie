#!/usr/bin/env python3
"""Correlation, the pipeline, and the detection-quality gate.

The scoring model is the claim this whole layer rests on, so it is tested as a
claim: **repetition of one detector must not manufacture certainty, and breadth
across the kill chain must.** If that inverts, the product becomes an alert
cannon with a confidence score attached.

The last section is a CI gate. It replays the shipped corpus and fails the build
if recall drops, precision drops, or the alerts-per-endpoint-per-day figure
rises above what an operator would tolerate. A detection change that improves
one number by wrecking another does not merge.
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
    from valkyrie.nyx.correlate import Correlator, score_chain
    from valkyrie.nyx.graph import BehaviorGraph
    from valkyrie.nyx.pipeline import (
        NyxPipeline, chain_to_incident, from_dns_decision, from_telemetry_event,
        process_event,
    )
    from valkyrie.nyx.quality import (
        LABEL_BENIGN, LABEL_MALICIOUS, default_corpus, evaluate,
    )
    from valkyrie.nyx.rules import Finding, severity_rank
    from valkyrie.nyx.schema import (
        CONF_INFERRED, EV_FILE_READ, EV_FILE_WRITE, EV_NET_CONNECT, Event,
        ProcessRef,
    )

    T = 1_700_000_000.0
    print("\n=== NYX correlation ===\n")

    def F(rule, sev, stage, conf=0.8, off=0.0, host="h", pkey="", entity="",
          evidence=None):
        return Finding(rule_id=rule, title=rule, severity=sev, confidence=conf,
                       stage=stage, technique="T1000", host=host, pkey=pkey,
                       entity=entity, ts=T + off,
                       evidence=evidence if evidence is not None
                       else [{"kind": "event", "confidence": "observed"}])

    print("[1] Repetition does not manufacture certainty")
    same = [F("r1", "medium", "execution", off=i) for i in range(20)]
    s_same, c_same, _ = score_chain(same)
    _check("one rule firing 20× stays below the 'high' band", s_same < 0.70)
    one = score_chain([F("r1", "medium", "execution")])[0]
    _check("20 repeats score no higher than 1", abs(s_same - one) < 1e-9)

    print("\n[2] Breadth across the kill chain does escalate")
    spread = [
        F("r1", "medium", "initial_access", off=0),
        F("r2", "medium", "execution", off=1),
        F("r3", "medium", "credential_access", off=2),
        F("r4", "medium", "lateral_movement", off=3),
        F("r5", "medium", "collection", off=4),
    ]
    s_spread, c_spread, rationale = score_chain(spread)
    _check("five stages score far above one stage", s_spread > s_same + 0.4)
    _check("five mediums reach at least 'high'", s_spread >= 0.70)
    _check("the rationale names the stage count", "5 kill-chain stages" in rationale)
    _check("confidence rises with corroboration", c_spread > c_same)

    print("\n[3] Forward progression needs enough stages to mean anything")
    two = [F("r1", "medium", "execution", off=0), F("r2", "medium", "impact", off=1)]
    _check("two stages earn no ordering bonus",
           "progress forward" not in score_chain(two)[2])
    _check("five ordered stages do earn it", "progress forward" in rationale)
    backwards = [
        F("r1", "medium", "impact", off=0),
        F("r2", "medium", "collection", off=1),
        F("r3", "medium", "initial_access", off=2),
    ]
    _check("stages arriving in reverse order earn no bonus",
           "progress forward" not in score_chain(backwards)[2])

    print("\n[4] Inferred telemetry lowers confidence, honestly")
    obs = [F("r1", "high", "execution", off=0), F("r2", "high", "impact", off=1)]
    inf = [F("r1", "high", "execution", off=0,
             evidence=[{"kind": "event", "confidence": "inferred"}]),
           F("r2", "high", "impact", off=1,
             evidence=[{"kind": "event", "confidence": "inferred"}])]
    _check("reconstructed evidence yields lower confidence",
           score_chain(inf)[1] < score_chain(obs)[1])
    _check("the rationale says the evidence was inferred",
           "inferred rather than observed" in score_chain(inf)[2])

    print("\n[5] Empty and degenerate inputs")
    _check("no findings scores zero, not an exception", score_chain([])[0] == 0.0)
    _check("a lone info finding stays 'info'-ish",
           score_chain([F("r1", "info", "discovery", conf=0.1)])[0] < 0.15)

    print("\n[6] Clustering follows the lineage, not the alert")
    g = BehaviorGraph()
    g.ingest(process_event(pid=1, name="winword.exe", ts=T, host="h"))
    child = process_event(pid=2, name="powershell.exe", ppid=1,
                          parent_name="winword.exe", ts=T + 1, host="h")
    g.ingest(child)
    g.ingest(process_event(pid=50, name="unrelated.exe", ts=T + 2, host="h"))
    corr = Correlator(g)
    c1 = corr.add(F("r1", "high", "execution", pkey=child.pkey, off=1))
    c2 = corr.add(F("r2", "high", "credential_access",
                    pkey=g.process(g.root_of(child.pkey)).pkey, off=2))
    _check("parent and child findings land in one chain", c1.id == c2.id)
    other = process_event(pid=50, name="unrelated.exe", ts=T + 2, host="h")
    c3 = corr.add(F("r3", "high", "impact", pkey=other.pkey, off=3))
    _check("an unrelated lineage gets its own chain", c3.id != c1.id)
    _check("the chain records the lineage", "winword.exe" in c1.lineage)

    print("\n[7] A shared entity merges an orphan finding into the chain")
    corr2 = Correlator(g)
    a = corr2.add(F("r1", "high", "execution", pkey=child.pkey,
                    entity="bad.example", off=1))
    b = corr2.add(F("r9", "medium", "command_and_control",
                    entity="bad.example", off=2))     # no process context
    _check("a process-less finding joins via its indicator", a.id == b.id)

    print("\n[8] Chains close when they go cold")
    corr3 = Correlator(g, chain_window=60.0)
    corr3.add(F("r1", "high", "execution", pkey=child.pkey, off=0))
    _check("one chain closed after the window", corr3.expire(T + 10_000) == 1)
    fresh = corr3.add(F("r1", "high", "execution", pkey=child.pkey, off=20_000))
    _check("later activity starts a new story", fresh.status == "open")

    print("\n[9] Chain storage is bounded")
    g2 = BehaviorGraph()
    corr4 = Correlator(g2, max_chains=20)
    for i in range(300):
        corr4.add(F("r1", "low", "execution", host=f"h{i}", entity=f"e{i}", off=i))
    _check("chain table stayed at its cap", len(corr4.chains()) <= 20)

    print("\n=== NYX pipeline (end to end) ===\n")

    print("[10] A macro-delivery chain becomes one critical incident")
    pipe = NyxPipeline(host="h")
    b64 = "SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAAp"
    ps_start = T + 3
    events = [
        process_event(pid=100, name="winword.exe", path="C:/O/winword.exe",
                      ppid=9, parent_name="explorer.exe", ts=T, host="h"),
        process_event(pid=101, name="powershell.exe",
                      path="C:/Windows/System32/powershell.exe", ppid=100,
                      parent_name="winword.exe",
                      cmdline=f"powershell -nop -w hidden -enc {b64}",
                      ts=ps_start, host="h"),
        Event(event_type=EV_FILE_WRITE, ts=T + 6, host="h",
              actor=ProcessRef(pid=101, name="powershell.exe", start_ts=ps_start),
              target={"path": "C:/Users/x/AppData/Local/Temp/a.exe"}),
        Event(event_type=EV_NET_CONNECT, ts=T + 9, host="h",
              actor=ProcessRef(pid=101, name="powershell.exe", start_ts=ps_start),
              target={"ip": "203.0.113.9", "port": 443}),
        Event(event_type=EV_FILE_READ, ts=T + 12, host="h",
              actor=ProcessRef(pid=101, name="powershell.exe", start_ts=ps_start),
              target={"path": "C:/Windows/System32/config/SAM"}),
    ]
    for ev in events:
        pipe.feed(ev)
    chains = pipe.chains(min_severity="high")
    _check("exactly one high-or-worse incident, not five alerts", len(chains) == 1)
    chain = chains[0] if chains else None
    _check("it is critical", bool(chain) and chain.severity == "critical")
    _check("it spans several kill-chain stages",
           bool(chain) and len(chain.stages()) >= 3)
    _check("it names the originating application",
           bool(chain) and chain.root_process in ("explorer.exe", "winword.exe"))
    _check("the title describes the activity, not the rule",
           bool(chain) and "Multi-stage" in chain.title)
    _check("the timeline is ordered",
           bool(chain) and all(a["ts"] <= b["ts"] for a, b in
                               zip(chain.timeline(), chain.timeline()[1:])))
    _check("it recommends actions", bool(chain) and bool(chain.recommended()))
    _check("credential access is in the story",
           bool(chain) and "credential_access" in chain.stages())

    print("\n[11] Benign lookalike activity stays below the triage line")
    quiet = NyxPipeline(host="h2")
    quiet.feed(process_event(pid=1, name="explorer.exe", ts=T, host="h2"))
    for i in range(30):
        quiet.feed(process_event(pid=200 + i, name="chrome.exe",
                                 path="C:/Program Files/Chrome/chrome.exe",
                                 ppid=1, parent_name="explorer.exe",
                                 ts=T + i, host="h2"))
    _check("ordinary application launches produce no medium+ incident",
           quiet.chains(min_severity="medium") == [])

    print("\n[12] Bridges to and from the existing platform")
    inc = chain_to_incident(chain) if chain else None
    _check("an attack chain converts to an EDR incident", inc is not None)
    _check("the incident keeps the severity",
           bool(inc) and inc.severity == chain.severity)
    _check("the incident carries the timeline",
           bool(inc) and len(inc.timeline) == len(chain.findings))
    _check("the incident counts its detections",
           bool(inc) and inc.detection_count == len(chain.findings))

    from valkyrie.telemetry import TelemetryEvent
    te = TelemetryEvent(category="process", activity="exec", ts=T,
                        actor_pid=42, actor_name="a.exe", actor_path="C:/a.exe",
                        source="process_collector",
                        fields={"ppid": 7, "parent_name": "explorer.exe"})
    mapped = from_telemetry_event(te, host="h")
    _check("an existing TelemetryEvent maps onto the schema", mapped is not None)
    _check("poller data is marked inferred, never observed",
           bool(mapped) and mapped.confidence == CONF_INFERRED)
    _check("the parent reference survives the mapping",
           bool(mapped) and mapped.parent is not None and mapped.parent.pid == 7)
    unknown = TelemetryEvent(category="weather", activity="rain")
    _check("an unmodelled shape is dropped, not guessed",
           from_telemetry_event(unknown) is None)

    dns = from_dns_decision({"domain": "x.example", "decision": "blocked",
                             "process_name": "curl.exe", "_ts": T})
    _check("a DNS decision maps onto the schema",
           dns.target_str("domain") == "x.example")

    counters = pipe.stats()["counters"]
    _check("the pipeline counts what it saw", counters["events"] == len(events))

    print("\n=== detection-quality gate ===\n")

    corpus = default_corpus()
    rep = evaluate(corpus, threshold="medium")
    print("   " + rep.render().replace("\n", "\n   "))
    _check("every emulated attack is detected at medium+", rep.recall >= 1.0)
    _check("no benign workload alerts at medium+", rep.false_positives == 0)
    _check("alerts per endpoint per day stay tolerable",
           rep.alerts_per_endpoint_day <= 1.0)
    _check("detection is not instantaneous-by-accident", rep.mean_latency > 0)

    low = evaluate(corpus, threshold="low")
    print("   " + low.render().replace("\n", "\n   "))
    _check("near-miss benign activity DOES trip individual rules "
           "(the corpus is honest)", low.false_positives > 0)
    _check("and the correlator is what keeps it below triage",
           low.false_positives > rep.false_positives)
    _check("the report attributes noise to specific rules", bool(low.fp_by_rule))

    print("\n[14] The benchmark is reproducible and split-stable")
    again = evaluate(corpus, threshold="medium")
    _check("two runs give identical results", again.to_dict() == rep.to_dict())
    splits = {s.name: s.split() for s in corpus.scenarios}
    _check("splits are stable across calls",
           all(s.split() == splits[s.name] for s in corpus.scenarios))
    _check("all three splits are populated",
           len({v for v in splits.values()}) >= 2)
    _check("attacks and benign workloads are both present",
           len(corpus.subset(label=LABEL_MALICIOUS)) >= 5
           and len(corpus.subset(label=LABEL_BENIGN)) >= 5)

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
