"""Detection engine — rules that can express behavior, not just events.

A single-event rule engine can only ever say "powershell.exe ran". The
techniques that matter are sequences of individually-normal steps, so this
engine supports six rule kinds and every one of them produces an explanation:

    SingleEventRule   one observation matches a predicate
    ThresholdRule     N matching observations within a window, grouped by a key
    SequenceRule      ordered stages within a window, scoped to a lineage
    AncestryRule      a structural condition on the process lineage
    RarityRule        an entity this machine has (almost) never seen before
    BaselineRule      a numeric feature deviating from what this key normally does

Three things are enforced by the engine rather than left to rule authors,
because rule authors under deadline pressure always skip them:

**Evidence.** ``Finding.evidence`` carries the actual events and graph edges
that caused the fire, plus the lineage, plus a human-readable ``reason``. An
alert a defender cannot verify is an alert a defender learns to ignore.

**Deduplication.** A beacon blocked 400 times is one finding with a count, not
400 findings. Without this the correlator downstream drowns.

**A false-positive budget.** Every rule declares ``budget`` — the maximum
alerts per host per day it is allowed to produce. A rule that exceeds it is
automatically suppressed and reports that it was suppressed. This is the single
most important operational property in the file: it is what stops one bad rule
from destroying trust in the whole product, and it makes "we tune detections" a
mechanism instead of an intention.

Rules are pure and deterministic given (event, graph, state), so the quality
harness in ``quality.py`` can replay a corpus and get identical results every
time. Nothing here does I/O.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from .graph import BehaviorGraph
from .schema import Event

# ---------------------------------------------------------------------------
# Kill-chain stages — the vocabulary correlation reasons over
# ---------------------------------------------------------------------------
#
# Deliberately ATT&CK tactics, in the order an intrusion typically walks them.
# Correlation uses the *diversity* of stages, not the count of alerts, which is
# why this ordering is content and not decoration.

STAGES = (
    "initial_access", "execution", "persistence", "privilege_escalation",
    "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
)
_STAGE_RANK = {s: i for i, s in enumerate(STAGES)}


def stage_rank(stage: str) -> int:
    return _STAGE_RANK.get(str(stage).lower(), -1)


SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def severity_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev).lower(), 0)


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """One rule firing, with everything needed to judge it without re-querying."""
    rule_id:     str
    title:       str
    severity:    str
    confidence:  float                       # 0.0–1.0, the rule's own certainty
    stage:       str                         # ATT&CK tactic
    technique:   str                         # e.g. "T1059.001"
    host:        str
    pkey:        str = ""                    # acting process, when applicable
    entity:      str = ""                    # the IOC-ish subject
    ts:          float = 0.0
    reason:      str = ""                    # why, in one sentence
    evidence:    list = field(default_factory=list)   # list[dict]
    ancestry:    list = field(default_factory=list)   # list[str] image names
    recommended: list = field(default_factory=list)   # analyst next steps
    count:       int = 1                     # deduplicated occurrences
    labels:      list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id, "title": self.title,
            "severity": self.severity, "confidence": round(self.confidence, 3),
            "stage": self.stage, "technique": self.technique,
            "host": self.host, "pkey": self.pkey, "entity": self.entity,
            "ts": self.ts, "reason": self.reason,
            "evidence": list(self.evidence), "ancestry": list(self.ancestry),
            "recommended": list(self.recommended), "count": self.count,
            "labels": list(self.labels),
        }

    def dedupe_key(self) -> tuple:
        return (self.rule_id, self.host, self.pkey, self.entity)


# ---------------------------------------------------------------------------
# Rule base
# ---------------------------------------------------------------------------

@dataclass
class Rule:
    """Metadata every rule must carry. Incomplete metadata is a merge blocker,
    not a style preference: severity without confidence, or a technique without
    known false positives, is how alert fatigue starts."""
    id:           str
    title:        str
    description:  str
    severity:     str
    confidence:   float
    stage:        str
    technique:    str
    data_sources: tuple                      # EV_* this rule needs
    fp_notes:     str                        # what benign activity looks like this
    recommended:  tuple = ()
    budget:       int = 25                   # max alerts/host/day before suppression
    enabled:      bool = True
    labels:       tuple = ()

    # -- to be implemented by kinds ------------------------------------
    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        raise NotImplementedError

    # -- helper --------------------------------------------------------
    def _finding(self, ev: Event, g: BehaviorGraph, *, entity: str = "",
                 reason: str = "", evidence: Optional[list] = None,
                 confidence: Optional[float] = None) -> Finding:
        return Finding(
            rule_id=self.id, title=self.title, severity=self.severity,
            confidence=self.confidence if confidence is None else confidence,
            stage=self.stage, technique=self.technique, host=ev.host,
            pkey=ev.pkey, entity=entity, ts=ev.ts,
            reason=reason or self.description,
            evidence=list(evidence or []),
            ancestry=g.ancestor_names(ev.pkey),
            recommended=list(self.recommended), labels=list(self.labels),
        )

    def fresh(self) -> "Rule":
        """A new instance with the same declaration and NO accumulated state.

        Threshold, sequence, rarity and baseline rules carry per-rule state
        (sliding windows, partial chain progress, streaming means). Because the
        content pack declares its rules at module level, handing those objects
        out directly would share that state across every pipeline in the
        process — two engines would contaminate each other's thresholds, and a
        benchmark's second run would inherit the first run's windows.

        ``dataclasses.replace`` rebuilds the instance through ``__init__``, so
        ``__post_init__`` reinitialises the state containers. Every consumer of
        the content pack goes through here.
        """
        import dataclasses
        return dataclasses.replace(self)

    def validate(self) -> list:
        """Return a list of metadata problems. Used by tests and CI, so a rule
        cannot ship without the fields an analyst needs."""
        problems = []
        if not self.id or " " in self.id:
            problems.append(f"{self.id!r}: id must be non-empty and space-free")
        if self.severity not in SEVERITIES:
            problems.append(f"{self.id}: severity {self.severity!r} not in {SEVERITIES}")
        if not 0.0 < self.confidence <= 1.0:
            problems.append(f"{self.id}: confidence must be in (0,1]")
        if stage_rank(self.stage) < 0:
            problems.append(f"{self.id}: stage {self.stage!r} is not an ATT&CK tactic")
        if not self.technique:
            problems.append(f"{self.id}: missing ATT&CK technique")
        if not self.fp_notes:
            problems.append(f"{self.id}: missing fp_notes — every rule has false positives")
        if not self.data_sources:
            problems.append(f"{self.id}: missing data_sources")
        if not self.recommended:
            problems.append(f"{self.id}: missing recommended analyst actions")
        if self.budget <= 0:
            problems.append(f"{self.id}: budget must be positive")
        return problems


Predicate = Callable[[Event, BehaviorGraph], bool]


# ---------------------------------------------------------------------------
# Kind 1 — single event
# ---------------------------------------------------------------------------

@dataclass
class SingleEventRule(Rule):
    match:      Optional[Predicate] = None
    entity_of:  Optional[Callable[[Event], str]] = None

    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        if ev.event_type not in self.data_sources:
            return None
        if not self.match or not self.match(ev, g):
            return None
        entity = self.entity_of(ev) if self.entity_of else (ev.actor.path or ev.actor.name)
        return self._finding(ev, g, entity=entity,
                             evidence=[_ev_evidence(ev)])


# ---------------------------------------------------------------------------
# Kind 2 — threshold over a window
# ---------------------------------------------------------------------------

@dataclass
class ThresholdRule(Rule):
    match:      Optional[Predicate] = None
    count:      int = 10
    window:     float = 60.0
    group_by:   Optional[Callable[[Event, BehaviorGraph], str]] = None
    distinct_on: Optional[Callable[[Event], str]] = None   # count distinct, not raw

    def __post_init__(self) -> None:
        self._state: dict[str, deque] = {}

    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        if ev.event_type not in self.data_sources:
            return None
        if not self.match or not self.match(ev, g):
            return None
        key = self.group_by(ev, g) if self.group_by else ev.pkey
        dq = self._state.setdefault(key, deque())
        dq.append((ev.ts, self.distinct_on(ev) if self.distinct_on else len(dq),
                   _ev_evidence(ev)))
        cutoff = ev.ts - self.window
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        observed = len({d[1] for d in dq}) if self.distinct_on else len(dq)
        if observed < self.count:
            return None
        # Reset so one burst produces one finding, not one per subsequent event.
        evidence = [d[2] for d in list(dq)[-8:]]
        dq.clear()
        return self._finding(
            ev, g, entity=key,
            reason=(f"{observed} {'distinct ' if self.distinct_on else ''}"
                    f"matching events within {int(self.window)}s (threshold {self.count})"),
            evidence=evidence)


# ---------------------------------------------------------------------------
# Kind 3 — ordered sequence within a window
# ---------------------------------------------------------------------------

@dataclass
class SequenceStage:
    name:  str
    match: Predicate


@dataclass
class SequenceRule(Rule):
    """The rule kind that makes this a behavioral engine.

    Stages must occur in order, within ``window`` seconds, in the same scope
    (by default the process *lineage* root — so a parent downloading and a
    child executing still counts as one chain). Progress is tracked per scope
    and expires, so a machine that does step 1 today and step 2 tomorrow does
    not alert.
    """
    stages:   tuple = ()
    window:   float = 300.0
    scope_by: Optional[Callable[[Event, BehaviorGraph], str]] = None

    def __post_init__(self) -> None:
        self._progress: dict[str, list] = {}   # scope -> [idx, first_ts, evidence]

    def _scope(self, ev: Event, g: BehaviorGraph) -> str:
        if self.scope_by:
            return self.scope_by(ev, g)
        return g.root_of(ev.pkey) or ev.host

    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        if not self.stages:
            return None
        scope = self._scope(ev, g)
        state = self._progress.get(scope)
        if state and (ev.ts - state[1]) > self.window:
            state = None                       # expired: the chain went cold
            self._progress.pop(scope, None)

        idx = state[0] if state else 0
        stage = self.stages[idx]
        if not stage.match(ev, g):
            # Allow a restart if the *first* stage matches again mid-chain.
            if idx > 0 and self.stages[0].match(ev, g):
                self._progress[scope] = [1, ev.ts, [_ev_evidence(ev, self.stages[0].name)]]
            return None

        evidence = (state[2] if state else [])
        evidence = evidence + [_ev_evidence(ev, stage.name)]
        first_ts = state[1] if state else ev.ts
        idx += 1
        if idx < len(self.stages):
            self._progress[scope] = [idx, first_ts, evidence]
            return None

        self._progress.pop(scope, None)
        names = " → ".join(s.name for s in self.stages)
        return self._finding(
            ev, g, entity=scope,
            reason=f"chain completed in {ev.ts - first_ts:.1f}s: {names}",
            evidence=evidence)


# ---------------------------------------------------------------------------
# Kind 4 — structural condition on the lineage
# ---------------------------------------------------------------------------

@dataclass
class AncestryRule(Rule):
    """Match on the *shape* of the lineage: which ancestors exist, what they
    were, and what the child is doing. Expresses "Office spawned a shell" and
    "a browser is the ultimate parent of a signed-binary-loading LOLBin"."""
    child_match:    Optional[Predicate] = None
    ancestor_names: tuple = ()
    max_depth:      int = 8

    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        if ev.event_type not in self.data_sources:
            return None
        if self.child_match and not self.child_match(ev, g):
            return None
        if not self.ancestor_names:
            return None
        anc = g.has_ancestor(ev.pkey, self.ancestor_names, self.max_depth)
        if anc is None:
            return None
        chain = " → ".join(g.ancestor_names(ev.pkey))
        return self._finding(
            ev, g, entity=ev.actor.path or ev.actor.name,
            reason=f"lineage {chain} — {anc.name} is an ancestor of {ev.actor.name}",
            evidence=[_ev_evidence(ev), {"kind": "ancestor", "name": anc.name,
                                         "pkey": anc.pkey, "path": anc.ref.path}])


# ---------------------------------------------------------------------------
# Kind 5 — rarity
# ---------------------------------------------------------------------------

@dataclass
class RarityRule(Rule):
    """Fire when the entity is one this machine has essentially never seen.

    Guarded by ``min_graph_age``: during the agent's first minutes everything is
    rare, and a rarity rule without that guard alerts on the entire machine on
    every install. That single omission is the most common way a home-grown EDR
    becomes unusable on day one.
    """
    entity_kind:  str = ""
    entity_of:    Optional[Callable[[Event], str]] = None
    max_count:    int = 2
    min_graph_age: float = 900.0
    extra_match:  Optional[Predicate] = None

    def __post_init__(self) -> None:
        self._started = 0.0

    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        if ev.event_type not in self.data_sources:
            return None
        if not self._started:
            self._started = ev.ts
        if (ev.ts - self._started) < self.min_graph_age:
            return None
        if self.extra_match and not self.extra_match(ev, g):
            return None
        value = self.entity_of(ev) if self.entity_of else ""
        if not value:
            return None
        seen = g.seen_count(self.entity_kind, value)
        # The current event is already folded in, so `seen` includes it.
        if seen > self.max_count:
            return None
        return self._finding(
            ev, g, entity=value,
            reason=f"{self.entity_kind} {value!r} seen {seen}× on this host "
                   f"(rare: threshold {self.max_count})",
            evidence=[_ev_evidence(ev), {"kind": "rarity", "entity": value,
                                         "seen_count": seen}])


# ---------------------------------------------------------------------------
# Kind 6 — baseline deviation
# ---------------------------------------------------------------------------

@dataclass
class BaselineRule(Rule):
    """Deviation of a numeric feature from what this key normally does.

    Uses a streaming mean/variance (Welford) per key, with a minimum
    observation count before any score is trusted — the same "time *and*
    evidence" discipline the application-trust engine already applies. A
    baseline that scores from its third observation is a random-number
    generator with a security label on it.
    """
    feature:      Optional[Callable[[Event, BehaviorGraph], float]] = None
    group_by:     Optional[Callable[[Event, BehaviorGraph], str]] = None
    sigma:        float = 4.0
    min_observations: int = 50
    direction:    str = "above"                 # above|below|both

    def __post_init__(self) -> None:
        self._stat: dict[str, list] = {}        # key -> [n, mean, m2]

    def evaluate(self, ev: Event, g: BehaviorGraph) -> Optional[Finding]:
        if ev.event_type not in self.data_sources or not self.feature:
            return None
        x = self.feature(ev, g)
        if x is None:
            return None
        key = self.group_by(ev, g) if self.group_by else f"{ev.host}:{ev.actor.name}"
        st = self._stat.setdefault(key, [0, 0.0, 0.0])
        n, mean, m2 = st
        n += 1
        delta = x - mean
        mean += delta / n
        m2 += delta * (x - mean)
        st[0], st[1], st[2] = n, mean, m2
        if n < self.min_observations:
            return None
        var = m2 / (n - 1)
        if var <= 0:
            return None
        z = (x - mean) / (var ** 0.5)
        if self.direction == "above" and z < self.sigma:
            return None
        if self.direction == "below" and z > -self.sigma:
            return None
        if self.direction == "both" and abs(z) < self.sigma:
            return None
        return self._finding(
            ev, g, entity=key,
            reason=f"{x:.2f} is {abs(z):.1f}σ from this key's baseline "
                   f"(mean {mean:.2f}, n={n})",
            evidence=[_ev_evidence(ev), {"kind": "baseline", "value": x,
                                         "mean": round(mean, 3),
                                         "sigma": round(z, 2), "n": n}])


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

@dataclass
class RuleHealth:
    """Operational state of one rule. Exported so the console can show *why* a
    rule stopped firing — a silently-suppressed rule is a lie by omission."""
    rule_id:    str
    fired:      int = 0
    suppressed: int = 0
    deduped:    int = 0
    over_budget: bool = False
    last_fire:  float = 0.0


class DetectionEngine:
    """Runs rules over a graph-backed event stream, with dedupe and FP budgets."""

    def __init__(self, graph: BehaviorGraph, rules: Iterable[Rule] = (), *,
                 dedupe_seconds: float = 300.0,
                 budget_window: float = 86400.0) -> None:
        self._g = graph
        self._rules: list = []
        self._lock = threading.RLock()
        self._dedupe: dict[tuple, list] = {}        # key -> [last_ts, Finding]
        self._dedupe_seconds = dedupe_seconds
        self._budget_window = budget_window
        self._fires: dict[tuple, deque] = {}        # (rule, host) -> deque[ts]
        self.health: dict[str, RuleHealth] = {}
        for r in rules:
            self.add(r)

    def add(self, rule: Rule) -> None:
        with self._lock:
            self._rules.append(rule)
            self.health.setdefault(rule.id, RuleHealth(rule_id=rule.id))

    def rules(self) -> list:
        with self._lock:
            return list(self._rules)

    def validate_all(self) -> list:
        problems = []
        for r in self.rules():
            problems.extend(r.validate())
        ids = [r.id for r in self.rules()]
        dupes = {i for i in ids if ids.count(i) > 1}
        problems.extend(f"duplicate rule id: {i}" for i in sorted(dupes))
        return problems

    # ------------------------------------------------------------------

    def evaluate(self, ev: Event) -> list:
        """Run every enabled rule against one event. Returns surviving findings.

        Order is fixed (registration order) so a replay of the same corpus
        produces byte-identical output — the property the quality harness needs
        to compare two rule packs honestly.
        """
        out = []
        with self._lock:
            rules = list(self._rules)
        for rule in rules:
            if not rule.enabled:
                continue
            h = self.health.setdefault(rule.id, RuleHealth(rule_id=rule.id))
            if h.over_budget:
                h.suppressed += 1
                continue
            try:
                f = rule.evaluate(ev, self._g)
            except Exception as exc:                # a bad rule must not stop the engine
                h.suppressed += 1
                rule.enabled = False
                out.append(_engine_note(
                    ev, rule, f"rule disabled after raising {type(exc).__name__}: {exc}"))
                continue
            if f is None:
                continue
            if self._over_budget(rule, f, h):
                continue
            kept = self._dedupe_finding(f, h)
            if kept is not None:
                h.fired += 1
                h.last_fire = f.ts
                out.append(kept)
        return out

    # -- budget & dedupe ------------------------------------------------

    def _over_budget(self, rule: Rule, f: Finding, h: RuleHealth) -> bool:
        key = (rule.id, f.host)
        dq = self._fires.setdefault(key, deque())
        cutoff = f.ts - self._budget_window
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(f.ts)
        if len(dq) <= rule.budget:
            return False
        h.over_budget = True
        h.suppressed += 1
        return True

    def _dedupe_finding(self, f: Finding, h: RuleHealth) -> Optional[Finding]:
        key = f.dedupe_key()
        prev = self._dedupe.get(key)
        if prev and (f.ts - prev[0]) < self._dedupe_seconds:
            prev[0] = f.ts
            prev[1].count += 1
            prev[1].ts = f.ts
            h.deduped += 1
            return None
        self._dedupe[key] = [f.ts, f]
        if len(self._dedupe) > 20_000:            # bounded, like everything else
            oldest = min(self._dedupe.items(), key=lambda kv: kv[1][0])[0]
            self._dedupe.pop(oldest, None)
        return f

    # ------------------------------------------------------------------

    def stats(self) -> dict:
        with self._lock:
            return {
                "rules": len(self._rules),
                "enabled": sum(1 for r in self._rules if r.enabled),
                "over_budget": sorted(h.rule_id for h in self.health.values()
                                      if h.over_budget),
                "fired": sum(h.fired for h in self.health.values()),
                "deduped": sum(h.deduped for h in self.health.values()),
                "suppressed": sum(h.suppressed for h in self.health.values()),
            }

    def reset_budgets(self) -> None:
        """Re-enable budget-suppressed rules — what an operator does after
        tuning. Kept explicit so nothing silently un-suppresses itself."""
        with self._lock:
            self._fires.clear()
            for h in self.health.values():
                h.over_budget = False


# ---------------------------------------------------------------------------
# evidence helpers
# ---------------------------------------------------------------------------

def _ev_evidence(ev: Event, stage: str = "") -> dict:
    d = {
        "kind": "event",
        "event_type": ev.event_type,
        "ts": ev.ts,
        "process": ev.actor.name,
        "pid": ev.actor.pid,
        "path": ev.actor.path,
        "target": dict(ev.target),
        "source": ev.source,
        "confidence": ev.confidence,
    }
    if stage:
        d["stage"] = stage
    return d


def _engine_note(ev: Event, rule: Rule, message: str) -> Finding:
    """A finding about the engine itself.

    Carries the event that triggered the failure: a broken rule is a coverage
    gap, and the first question an operator asks is "on what input?".
    """
    return Finding(
        rule_id="nyx.engine", title="Detection rule disabled",
        severity="medium", confidence=1.0, stage="defense_evasion",
        technique="—", host=ev.host, entity=rule.id, ts=ev.ts,
        reason=message,
        evidence=[_ev_evidence(ev), {"kind": "rule", "rule_id": rule.id,
                                     "title": rule.title, "stage": rule.stage}],
        recommended=["Review the rule's implementation", "Re-enable after fixing"],
        labels=["engine"])


__all__ = [
    "AncestryRule", "BaselineRule", "DetectionEngine", "Finding", "RarityRule",
    "Rule", "RuleHealth", "SequenceRule", "SequenceStage", "SingleEventRule",
    "STAGES", "SEVERITIES", "ThresholdRule", "severity_rank", "stage_rank",
]
