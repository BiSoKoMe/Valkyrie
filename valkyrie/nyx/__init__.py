"""NYX — Valkyrie's behavioral detection layer.

Valkyrie's existing detection is event-shaped: a domain is bad, an IP is
blocked, a process name looks like a LOLBin. That catches what is already known
and misses everything that is composed of individually-normal steps — which is
now the majority of real intrusions.

NYX changes the shape of the question:

    EVENTS → entities → relationships → lineage → sequence → risk → incident

  ``schema``     normalized events with stable process identity and ancestry
  ``graph``      the causal entity/relationship graph, bounded and time-windowed
  ``rules``      six rule kinds, evidence, dedupe, and per-rule FP budgets
  ``content``    the shipped ATT&CK-mapped rule pack
  ``correlate``  weak signals → one scored, explainable attack chain
  ``quality``    the benchmark that measures precision, FP rate and coverage
  ``pipeline``   the facade, plus adapters to and from the existing platform

Scope, honestly: NYX is the *reasoning* layer. Its output is only as good as
the telemetry beneath it, and today that telemetry is a userland poller plus
DNS — which is why every event carries a collector-confidence field and why the
correlator weighs inferred data lower than observed data. The layer is built to
be strictly better the moment a kernel-grade sensor lands underneath it, and to
say plainly, until then, what it cannot see.

Nothing here does I/O or leaves the machine.
"""

from .correlate import AttackChain, Correlator, score_chain
from .graph import BehaviorGraph, Edge, ProcessNode
from .pipeline import (
    NyxPipeline, chain_to_incident, from_dns_decision, from_telemetry_event,
    process_event,
)
from .rules import DetectionEngine, Finding, Rule
from .schema import Event, ProcessRef

__all__ = [
    "AttackChain", "BehaviorGraph", "Correlator", "DetectionEngine", "Edge",
    "Event", "Finding", "NyxPipeline", "ProcessNode", "ProcessRef", "Rule",
    "chain_to_incident", "from_dns_decision", "from_telemetry_event",
    "process_event", "score_chain",
]
