"""Correlator — many weak signals into one true story.

Five separate MEDIUM alerts are worse than useless: they are five things a human
must read and dismiss. The same five, recognised as one progression

    initial_access → execution → credential_access → lateral_movement → collection

are a CRITICAL incident with a narrative. That transformation is the whole point
of this module, and it rests on one insight the scoring makes explicit:

**Stage diversity is the signal; alert volume is not.**

A rule firing 40 times is one piece of evidence repeated 40 times. Four
different rules covering four different ATT&CK tactics on the same lineage is
four independent pieces of evidence — which is a completely different claim
about the world. The scorer therefore:

  1. Takes the **strongest evidence per rule**, not the sum — repetition of one
     detector cannot manufacture certainty.
  2. Combines distinct rules with a **noisy-OR**, the standard model for
     independent-ish evidence, so probability saturates instead of exploding.
  3. Applies a **stage-diversity multiplier in log-odds space**, so breadth
     across the kill chain raises confidence while a single noisy detector,
     however loud, cannot reach CRITICAL alone.
  4. Adds a small bonus when the stages arrive in **forward ATT&CK order**,
     because intrusions walk forward and coincidences do not.

Clustering uses the behavior graph: findings on the same process lineage belong
to the same story. Findings with no process context (a DNS-only detection, an
authentication event) cluster by host plus entity, and merge into a lineage
cluster the moment a shared entity links them.

Everything is explainable: an ``AttackChain`` carries its findings, its per-stage
breakdown, its timeline, its entities, and a ``rationale`` that states in plain
words why the score is what it is. A confidence number a defender cannot
interrogate is a number they will not act on.
"""

from __future__ import annotations

import math
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .graph import BehaviorGraph
from .rules import Finding, STAGES, severity_rank, stage_rank

# ---------------------------------------------------------------------------
# Scoring constants — deliberately few, deliberately named
# ---------------------------------------------------------------------------

# Base probability that a finding of this severity reflects a real intrusion,
# before the rule's own confidence is applied. These are priors, not truths:
# they are the knobs an operator tunes, so they live in one visible place.
_SEVERITY_PRIOR = {
    "info":     0.02,
    "low":      0.08,
    "medium":   0.25,
    "high":     0.55,
    "critical": 0.80,
}

# How much each additional distinct kill-chain stage multiplies the log-odds.
_STAGE_GAIN = 0.28
_STAGE_GAIN_CAP = 2.2

# Bonus applied when the observed stages progress forward through the chain.
_ORDER_BONUS = 0.35

# Score → severity. A chain must clear a real bar to be called critical.
_SEVERITY_BANDS = (
    (0.90, "critical"),
    (0.70, "high"),
    (0.40, "medium"),
    (0.15, "low"),
    (0.00, "info"),
)

_EPS = 1e-6


def _logit(p: float) -> float:
    p = min(max(p, _EPS), 1 - _EPS)
    return math.log(p / (1 - p))


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1 / (1 + z)
    z = math.exp(x)
    return z / (1 + z)


def _band(score: float) -> str:
    for threshold, sev in _SEVERITY_BANDS:
        if score >= threshold:
            return sev
    return "info"


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------

@dataclass
class AttackChain:
    """A correlated incident: what happened, in what order, and how sure we are."""
    id:          str
    host:        str
    cluster_key: str
    title:       str = ""
    severity:    str = "info"
    score:       float = 0.0
    confidence:  float = 0.0
    status:      str = "open"
    first_ts:    float = 0.0
    last_ts:     float = 0.0
    findings:    list = field(default_factory=list)          # list[Finding]
    entities:    dict = field(default_factory=dict)          # kind -> sorted list
    rationale:   str = ""
    root_process: str = ""
    lineage:     list = field(default_factory=list)          # image names, root→leaf

    # -- derived views --------------------------------------------------

    def stages(self) -> list:
        """Distinct stages present, in ATT&CK order."""
        seen = {f.stage for f in self.findings if stage_rank(f.stage) >= 0}
        return [s for s in STAGES if s in seen]

    def timeline(self) -> list:
        """One dated line per finding, oldest first — the analyst's narrative."""
        out = []
        for f in sorted(self.findings, key=lambda x: x.ts):
            out.append({
                "ts": f.ts, "stage": f.stage, "severity": f.severity,
                "rule_id": f.rule_id, "title": f.title, "reason": f.reason,
                "entity": f.entity, "count": f.count,
                "technique": f.technique,
            })
        return out

    def recommended(self) -> list:
        """De-duplicated analyst actions across every contributing finding,
        strongest-severity first — so the first line is the one that matters."""
        seen, out = set(), []
        for f in sorted(self.findings, key=lambda x: -severity_rank(x.severity)):
            for r in f.recommended:
                if r not in seen:
                    seen.add(r)
                    out.append(r)
        return out

    def techniques(self) -> list:
        seen, out = set(), []
        for f in sorted(self.findings, key=lambda x: x.ts):
            if f.technique and f.technique not in seen:
                seen.add(f.technique)
                out.append(f.technique)
        return out

    def to_dict(self) -> dict:
        return {
            "id": self.id, "host": self.host, "cluster_key": self.cluster_key,
            "title": self.title, "severity": self.severity,
            "score": round(self.score, 4), "confidence": round(self.confidence, 3),
            "status": self.status, "first_ts": self.first_ts, "last_ts": self.last_ts,
            "stages": self.stages(), "techniques": self.techniques(),
            "entities": {k: list(v) for k, v in self.entities.items()},
            "lineage": list(self.lineage), "root_process": self.root_process,
            "rationale": self.rationale,
            "finding_count": len(self.findings),
            "timeline": self.timeline(),
            "recommended": self.recommended(),
        }


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def score_chain(findings: Iterable[Finding]) -> tuple:
    """Return (score, confidence, rationale) for a set of findings.

    Pure and deterministic — the quality harness scores replayed corpora with
    this exact function, and the console shows the rationale verbatim.
    """
    fs = list(findings)
    if not fs:
        return 0.0, 0.0, "no findings"

    # 1. Strongest evidence per rule. Repetition is not independent evidence.
    per_rule: dict[str, float] = {}
    for f in fs:
        p = _SEVERITY_PRIOR.get(f.severity, 0.05) * max(0.0, min(1.0, f.confidence))
        p = min(max(p, 0.01), 0.95)
        if p > per_rule.get(f.rule_id, 0.0):
            per_rule[f.rule_id] = p

    # 2. Noisy-OR across distinct rules.
    combined = 1.0
    for p in per_rule.values():
        combined *= (1.0 - p)
    base = 1.0 - combined

    # 3. Stage diversity multiplier, applied in log-odds space.
    stages_present = [s for s in STAGES if s in {f.stage for f in fs}]
    diversity = len(stages_present)
    multiplier = min(1.0 + _STAGE_GAIN * max(0, diversity - 1), _STAGE_GAIN_CAP)

    # 4. Forward-progression bonus: do the stages advance through the chain?
    ordered = _is_forward_progression(fs)
    logit = _logit(base) * multiplier + (_ORDER_BONUS if ordered else 0.0)
    score = _sigmoid(logit)

    # Confidence is *not* the score. It answers "how much do we trust the inputs"
    # rather than "how bad is this", and is degraded by inferred/unstable data.
    inferred = sum(1 for f in fs for e in f.evidence
                   if isinstance(e, dict) and e.get("confidence") == "inferred")
    total_ev = sum(1 for f in fs for e in f.evidence if isinstance(e, dict)) or 1
    quality = 1.0 - 0.4 * (inferred / total_ev)
    breadth = min(1.0, 0.55 + 0.15 * len(per_rule))
    confidence = max(0.05, min(0.99, score * quality * breadth))

    rationale = (
        f"{len(per_rule)} distinct detection{'s' if len(per_rule) != 1 else ''} "
        f"across {diversity} kill-chain stage{'s' if diversity != 1 else ''} "
        f"({', '.join(stages_present) or 'none'}); "
        f"combined evidence {base:.2f}, diversity ×{multiplier:.2f}"
        + (", stages progress forward" if ordered else "")
        + (f", {inferred}/{total_ev} evidence items inferred rather than observed"
           if inferred else "")
        + f" → score {score:.2f}"
    )
    return score, confidence, rationale


def _is_forward_progression(findings: Iterable[Finding]) -> bool:
    """True when the distinct stages, ordered by time, mostly advance forward.

    Requires at least three stages: with two, 'forward' is a coin flip and the
    bonus would be noise dressed as insight.
    """
    seq, seen = [], set()
    for f in sorted(findings, key=lambda x: x.ts):
        r = stage_rank(f.stage)
        if r < 0 or f.stage in seen:
            continue
        seen.add(f.stage)
        seq.append(r)
    if len(seq) < 3:
        return False
    forward = sum(1 for a, b in zip(seq, seq[1:]) if b > a)
    return forward >= (len(seq) - 1) * 0.75


# ---------------------------------------------------------------------------
# The correlator
# ---------------------------------------------------------------------------

class Correlator:
    """Groups findings into attack chains and keeps their scores current."""

    def __init__(self, graph: BehaviorGraph, *,
                 chain_window: float = 3600.0,
                 max_chains: int = 500,
                 max_findings_per_chain: int = 200) -> None:
        self._g = graph
        self._lock = threading.RLock()
        self._chains: dict[str, AttackChain] = {}          # id -> chain
        self._by_cluster: dict[str, str] = {}              # cluster key -> chain id
        self._by_entity: dict[tuple, str] = {}             # (host, entity) -> chain id
        self._window = chain_window
        self._max_chains = max_chains
        self._max_findings = max_findings_per_chain

    # ------------------------------------------------------------------

    def add(self, finding: Finding) -> AttackChain:
        """Fold one finding in, returning the chain it belongs to (updated)."""
        with self._lock:
            chain = self._chain_for(finding)
            self._attach(chain, finding)
            self._rescore(chain)
            self._evict()
            return chain

    def add_many(self, findings: Iterable[Finding]) -> list:
        touched = {}
        for f in findings:
            c = self.add(f)
            touched[c.id] = c
        return list(touched.values())

    # -- clustering -----------------------------------------------------

    def _cluster_key(self, f: Finding) -> str:
        """Lineage root when we have process context; host+entity otherwise.

        Using the lineage root is what lets a parent's download and a child's
        exfiltration land in one story without any rule knowing about the other.
        """
        if f.pkey:
            root = self._g.root_of(f.pkey)
            if root:
                return f"{f.host}/lineage/{root}"
        if f.entity:
            return f"{f.host}/entity/{f.entity}"
        return f"{f.host}/host"

    def _chain_for(self, f: Finding) -> AttackChain:
        key = self._cluster_key(f)
        cid = self._by_cluster.get(key)
        chain = self._chains.get(cid) if cid else None

        # An entity seen in an existing *live* chain merges this finding into it
        # — that is how a DNS-only detection joins the process chain that caused
        # the lookup, without either rule knowing the other exists.
        if chain is None and f.entity:
            cid2 = self._by_entity.get((f.host, f.entity))
            cand = self._chains.get(cid2) if cid2 else None
            if cand is not None and (f.ts - cand.last_ts) <= self._window:
                chain = cand

        if chain is not None and (f.ts - chain.last_ts) > self._window:
            chain.status = "closed"           # went cold; start a fresh story
            self._by_cluster.pop(key, None)
            chain = None

        if chain is None:
            chain = AttackChain(id=f"chain_{uuid.uuid4().hex[:12]}", host=f.host,
                                cluster_key=key, first_ts=f.ts, last_ts=f.ts)
            self._chains[chain.id] = chain
            self._by_cluster[key] = chain.id
            if f.pkey:
                lineage = self._g.ancestry(f.pkey)
                chain.lineage = [n.name for n in lineage]
                chain.root_process = lineage[0].name if lineage else ""
        return chain

    def _attach(self, chain: AttackChain, f: Finding) -> None:
        chain.findings.append(f)
        if len(chain.findings) > self._max_findings:
            # Keep the strongest and the most recent: an unbounded chain is a
            # memory leak, and the middle of a long chain is the least useful
            # part to an analyst.
            chain.findings.sort(key=lambda x: (severity_rank(x.severity), x.ts))
            chain.findings = chain.findings[-self._max_findings:]
        chain.first_ts = min(chain.first_ts or f.ts, f.ts)
        chain.last_ts = max(chain.last_ts, f.ts)
        if f.entity:
            chain.entities.setdefault("indicator", [])
            if f.entity not in chain.entities["indicator"]:
                chain.entities["indicator"].append(f.entity)
            self._by_entity[(f.host, f.entity)] = chain.id
        if f.pkey and not chain.lineage:
            lineage = self._g.ancestry(f.pkey)
            chain.lineage = [n.name for n in lineage]
            chain.root_process = lineage[0].name if lineage else ""
        if chain.lineage:
            chain.entities.setdefault("process", [])
            for name in chain.lineage:
                if name and name not in chain.entities["process"]:
                    chain.entities["process"].append(name)

    def _rescore(self, chain: AttackChain) -> None:
        chain.score, chain.confidence, chain.rationale = score_chain(chain.findings)
        chain.severity = _band(chain.score)
        chain.title = self._title_for(chain)

    def _title_for(self, chain: AttackChain) -> str:
        """A title that says what happened, not which rule fired.

        Analysts triage by reading titles. 'Suspicious activity detected' is a
        title that has never helped anyone; the lineage and the stage span are
        what they actually need at a glance.
        """
        stages = chain.stages()
        subject = chain.root_process or (chain.entities.get("indicator") or [""])[0] or chain.host
        if len(stages) >= 3:
            return (f"Multi-stage activity on {chain.host}: "
                    f"{stages[0].replace('_', ' ')} → {stages[-1].replace('_', ' ')} "
                    f"via {subject}")
        strongest = max(chain.findings, key=lambda f: (severity_rank(f.severity), f.confidence))
        if subject and subject not in strongest.title:
            return f"{strongest.title} ({subject})"
        return strongest.title

    def _evict(self) -> None:
        if len(self._chains) <= self._max_chains:
            return
        victims = sorted(self._chains.values(),
                         key=lambda c: (severity_rank(c.severity), c.last_ts))
        for chain in victims[: len(self._chains) - self._max_chains]:
            self._chains.pop(chain.id, None)
            if self._by_cluster.get(chain.cluster_key) == chain.id:
                self._by_cluster.pop(chain.cluster_key, None)
            for key, cid in list(self._by_entity.items()):
                if cid == chain.id:
                    self._by_entity.pop(key, None)

    # ------------------------------------------------------------------

    def chains(self, *, min_severity: str = "info", status: str = "") -> list:
        want = severity_rank(min_severity)
        with self._lock:
            out = [c for c in self._chains.values()
                   if severity_rank(c.severity) >= want
                   and (not status or c.status == status)]
        out.sort(key=lambda c: (-severity_rank(c.severity), -c.last_ts))
        return out

    def get(self, chain_id: str) -> Optional[AttackChain]:
        with self._lock:
            return self._chains.get(chain_id)

    def expire(self, now: float) -> int:
        """Close chains that have gone quiet. Returns how many closed."""
        with self._lock:
            n = 0
            for chain in self._chains.values():
                if chain.status == "open" and (now - chain.last_ts) > self._window:
                    chain.status = "closed"
                    self._by_cluster.pop(chain.cluster_key, None)
                    n += 1
            return n

    def stats(self) -> dict:
        with self._lock:
            by_sev: dict[str, int] = {}
            for c in self._chains.values():
                by_sev[c.severity] = by_sev.get(c.severity, 0) + 1
            return {
                "chains": len(self._chains),
                "open": sum(1 for c in self._chains.values() if c.status == "open"),
                "by_severity": by_sev,
                "findings": sum(len(c.findings) for c in self._chains.values()),
            }


__all__ = ["AttackChain", "Correlator", "score_chain"]
