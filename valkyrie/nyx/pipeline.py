"""NyxPipeline — the facade the rest of Valkyrie talks to.

    telemetry → normalize → graph → rules → correlate → attack chain

One object owns that path so callers never wire four components by hand and
never get the order wrong (the graph must ingest *before* rules evaluate, or
lineage queries inside a rule see a machine that has not happened yet).

It also carries the adapters in both directions:

  * **In** — Valkyrie's existing ``TelemetryEvent`` stream and raw DNS decisions
    map onto the normalized schema, so the behavioral layer starts producing
    value on today's collectors and gets strictly better when a real sensor
    lands. Poller-sourced events are marked ``inferred``, which the correlator
    weighs down; the platform never presents reconstructed data as observed.
  * **Out** — an ``AttackChain`` converts to the existing EDR ``Incident`` shape,
    so the shipped console, store and response actions work unchanged. NYX adds
    a brain; it does not fork the product.

Fan-out uses the shared ``EventBus`` so the dashboard's live WebSocket picks up
chains with no new transport.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Iterable, Optional

from ..eventbus import EventBus
from .correlate import AttackChain, Correlator
from .graph import BehaviorGraph
from .rules import DetectionEngine, Finding, severity_rank
from .schema import (
    CONF_INFERRED, CONF_OBSERVED,
    EV_DNS_QUERY, EV_NET_CONNECT, EV_PROCESS_START,
    Event, ProcessRef, cmdline_features,
)

# ---------------------------------------------------------------------------
# Inbound adapters
# ---------------------------------------------------------------------------

# Existing TelemetryEvent (category, activity) → normalized event type.
_TELEMETRY_MAP = {
    ("dns", "query"):       EV_DNS_QUERY,
    ("process", "exec"):    EV_PROCESS_START,
    ("network", "connect"): EV_NET_CONNECT,
}


def from_telemetry_event(te, host: str = "localhost") -> Optional[Event]:
    """Map a ``valkyrie.telemetry.TelemetryEvent`` onto the normalized schema.

    Returns None for a shape this layer does not model — dropping loudly (the
    caller counts it) rather than inventing an event type is deliberate: a
    silent mapping guess is how ontologies rot.
    """
    etype = _TELEMETRY_MAP.get((te.category, te.activity))
    if etype is None:
        return None

    fields = dict(te.fields or {})
    actor = ProcessRef(
        pid=te.actor_pid, ppid=int(fields.get("ppid", 0) or 0),
        name=te.actor_name, path=te.actor_path,
        # The process collector's ``ts`` *is* the process create time, which
        # makes the resulting process key stable. For other categories we have
        # no start time and the graph reconciles by live PID.
        start_ts=te.ts if etype == EV_PROCESS_START else 0.0,
        cmdline=str(fields.get("cmdline", "")),
    )
    parent = None
    if fields.get("ppid") or fields.get("parent_name"):
        parent = ProcessRef(pid=int(fields.get("ppid", 0) or 0),
                            name=str(fields.get("parent_name", "")))

    return Event(
        event_type=etype, ts=te.ts, host=host,
        actor=actor, parent=parent,
        target=dict(te.target or {}),
        source=te.source or "telemetry",
        # Everything from the current pollers is reconstructed after the fact.
        confidence=CONF_INFERRED if te.source in
                   ("process_collector", "network_collector") else CONF_OBSERVED,
        labels=list(te.labels or []),
        fields=fields,
    )


def from_dns_decision(event: dict, host: str = "localhost") -> Event:
    """Map one Store DNS-decision dict onto a normalized DNS event."""
    if event.get("type") == "event" and isinstance(event.get("event"), dict):
        event = event["event"]
    ts = float(event.get("_ts") or 0.0) or time.time()
    return Event(
        event_type=EV_DNS_QUERY, ts=ts, host=host,
        actor=ProcessRef(pid=int(event.get("process_pid", 0) or 0),
                         name=str(event.get("process_name", ""))),
        target={"domain": str(event.get("domain", "")),
                "decision": str(event.get("decision", ""))},
        source="dns_interceptor",
        confidence=CONF_OBSERVED,
        labels=[str(event.get("decision", ""))] if event.get("decision") else [],
        fields={"suspicion": float(event.get("suspicion", 0.0) or 0.0),
                "reason": str(event.get("reason", ""))},
    )


def process_event(*, pid: int, name: str, path: str = "", ppid: int = 0,
                  parent_name: str = "", cmdline: str = "", ts: float = 0.0,
                  host: str = "localhost", user: str = "", signed: bool = False,
                  signer: str = "", sha256: str = "", integrity: str = "",
                  source: str = "sensor",
                  confidence: str = CONF_OBSERVED) -> Event:
    """Build a process-start event. The shape a real sensor emits, and the one
    the tests and the quality corpora use — so the corpora exercise exactly the
    path production takes."""
    ts = ts or time.time()
    actor = ProcessRef(pid=pid, ppid=ppid, name=name, path=path, cmdline=cmdline,
                       start_ts=ts, user=user, signed=signed, signer=signer,
                       sha256=sha256, integrity=integrity)
    actor.features = cmdline_features(cmdline)
    parent = ProcessRef(pid=ppid, name=parent_name) if (ppid or parent_name) else None
    return Event(event_type=EV_PROCESS_START, ts=ts, host=host, user=user,
                 actor=actor, parent=parent, source=source, confidence=confidence)


# ---------------------------------------------------------------------------
# Outbound adapter — AttackChain → the existing EDR Incident
# ---------------------------------------------------------------------------

def chain_to_incident(chain: AttackChain):
    """Convert a chain into the shipped ``edr.schema.Incident``.

    Kept here rather than in ``edr/`` so the EDR package has no dependency on
    NYX: the console works with or without the behavioral layer, which is the
    removability contract this layer promised.
    """
    from ..edr.schema import Incident, TimelineEntry

    inc = Incident(
        title=chain.title or "Correlated activity",
        severity=chain.severity,
        category="behavioral",
        entity=(chain.entities.get("indicator") or [""])[0],
        process_name=chain.root_process,
        status="open" if chain.status == "open" else "resolved",
        detection_count=len(chain.findings),
    )
    inc.id = chain.id
    inc.notes = chain.rationale
    inc.timeline = [
        TimelineEntry(
            kind="detection",
            summary=f"[{row['stage']}] {row['title']} — {row['reason']}",
            data={"rule_id": row["rule_id"], "technique": row["technique"],
                  "severity": row["severity"], "entity": row["entity"],
                  "count": row["count"], "ts": row["ts"]},
        ).to_dict()
        for row in chain.timeline()
    ]
    return inc


# ---------------------------------------------------------------------------
# The pipeline
# ---------------------------------------------------------------------------

class NyxPipeline:
    """graph + rules + correlation, wired in the only correct order."""

    def __init__(self, *, host: str = "localhost", rules: Optional[Iterable] = None,
                 graph: Optional[BehaviorGraph] = None,
                 chain_window: float = 3600.0,
                 emit_min_severity: str = "low") -> None:
        from .content import builtin_rules
        self.host = host
        self.graph = graph or BehaviorGraph()
        self.engine = DetectionEngine(self.graph,
                                      builtin_rules() if rules is None else rules)
        self.correlator = Correlator(self.graph, chain_window=chain_window)
        self._bus = EventBus("nyx")
        self._lock = threading.RLock()
        self._emit_floor = severity_rank(emit_min_severity)
        self._emitted: dict[str, tuple] = {}       # chain id -> (severity, n findings)
        self.counters = {"events": 0, "unmapped": 0, "findings": 0, "chains": 0}

    # -- ingestion ------------------------------------------------------

    def feed(self, ev: Event) -> list:
        """Ingest one normalized event. Returns chains that materially changed.

        'Materially' means the chain is new, its severity rose, or it gained
        findings — so a caller can drive a UI or a notifier without re-rendering
        an unchanged incident on every event.
        """
        with self._lock:
            self.counters["events"] += 1
            self.graph.ingest(ev)
            findings = self.engine.evaluate(ev)
            if not findings:
                return []
            self.counters["findings"] += len(findings)
            touched = self.correlator.add_many(findings)
            changed = []
            for chain in touched:
                sig = (chain.severity, len(chain.findings))
                if self._emitted.get(chain.id) == sig:
                    continue
                self._emitted[chain.id] = sig
                if severity_rank(chain.severity) < self._emit_floor:
                    continue
                changed.append(chain)
            self.counters["chains"] = len(self.correlator.chains())
        for chain in changed:
            self._bus.publish({"type": "nyx.chain", "chain": chain.to_dict()})
        return changed

    def feed_telemetry(self, te) -> list:
        ev = from_telemetry_event(te, self.host)
        if ev is None:
            self.counters["unmapped"] += 1
            return []
        return self.feed(ev)

    def feed_dns_decision(self, decision: dict) -> list:
        return self.feed(from_dns_decision(decision, self.host))

    def feed_many(self, events: Iterable[Event]) -> list:
        out = {}
        for ev in events:
            for chain in self.feed(ev):
                out[chain.id] = chain
        return list(out.values())

    # -- wiring ---------------------------------------------------------

    def attach_store(self, store) -> None:
        """Subscribe to the live DNS-decision feed the dashboard already uses."""
        store.subscribe(lambda msg: self.feed_dns_decision(msg))

    def subscribe(self, handler: Callable[[dict], None]) -> None:
        self._bus.subscribe(handler, types=("nyx.chain",))

    # -- read side ------------------------------------------------------

    def chains(self, *, min_severity: str = "info") -> list:
        return self.correlator.chains(min_severity=min_severity)

    def incidents(self, *, min_severity: str = "low") -> list:
        return [chain_to_incident(c) for c in self.chains(min_severity=min_severity)]

    def maintain(self, now: float = 0.0) -> dict:
        """Periodic housekeeping — expiry and pruning. Safe to call often."""
        now = now or time.time()
        return {"chains_closed": self.correlator.expire(now),
                "processes_pruned": self.graph.prune(now)}

    def stats(self) -> dict:
        return {
            "counters": dict(self.counters),
            "graph": self.graph.stats(),
            "engine": self.engine.stats(),
            "correlator": self.correlator.stats(),
        }


__all__ = ["NyxPipeline", "chain_to_incident", "from_dns_decision",
           "from_telemetry_event", "process_event"]
