"""Collector contract — what every sensor tier must provide, and prove.

Valkyrie's telemetry has until now come from a `psutil` poller that is honest
about being a poller. Replacing it means more than "get better data": a sensor
that a defender relies on has obligations a poller does not, and this module
makes them structural rather than optional.

**A tier must report its own losses.** ``CollectorHealth.dropped`` is not
diagnostics, it is telemetry. A sensor that silently loses events is worse than
no sensor at all, because the gaps look like quiet rather than blindness. Every
tier counts what it could not deliver and surfaces it.

**A tier must say what it cannot see.** ``CapabilityReport`` records which tier
is running, which tiers were rejected, and — the part that matters — *why* each
was rejected, in words an operator can act on ("clang not found", "tracefs not
mounted"). "Endpoint protection is degraded" with no reason is an alert nobody
can resolve.

**A tier must never raise into the engine.** Collection runs beneath detection;
an exception in a collector must degrade the tier, not take the agent down. All
failure paths return a reason string.

Tiers, best first:

    ebpf      kernel tracepoints via CO-RE. Real-time, ordered, no missed
              short-lived processes, parent resolvable at event time.
    procfs    the existing psutil poller. Retained deliberately as the
              documented fallback, not deleted — a degraded sensor that says so
              beats no sensor.

A machine running a lower tier is *visibly* less protected: the tier is
reported to the console and forwarded upstream, so "why did we miss it" has an
answer recorded before the incident, not after.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

# Ordered best → worst. Selection walks this list and takes the first tier
# whose preflight passes.
TIERS = ("ebpf", "procfs")


@dataclass
class CollectorHealth:
    """Live operational state of one collector. Exported, alerted on, shown."""
    tier:        str = ""
    running:     bool = False
    started_at:  float = 0.0
    emitted:     int = 0
    dropped:     int = 0          # ring buffer was full — a genuine FAILURE
    throttled:   int = 0          # over a per-process budget — a policy DECISION
    filtered:    int = 0          # deliberately uninteresting — policy WORKING
    decode_errors: int = 0        # payloads that did not parse — a schema bug
    enrich_misses: int = 0        # best-effort enrichment that lost the race
    attached:    tuple = ()       # programs that attached
    unattached:  tuple = ()       # (program, reason) for those that did not
    last_event_ts: float = 0.0
    last_error:  str = ""

    @property
    def loss_ratio(self) -> float:
        """Fraction of *deliverable* events that were lost. CI budget: 0.0001.

        Only ``dropped`` counts. Throttled and filtered events were decisions,
        not failures, and folding them in here would let a sensor hide a real
        ring overflow behind an aggressive filter — the exact self-deception
        this three-way split exists to prevent.
        """
        total = self.emitted + self.dropped
        return (self.dropped / total) if total else 0.0

    @property
    def uptime(self) -> float:
        return (time.time() - self.started_at) if self.started_at else 0.0

    def to_dict(self) -> dict:
        return {
            "tier": self.tier, "running": self.running,
            "uptime_s": round(self.uptime, 1),
            "emitted": self.emitted, "dropped": self.dropped,
            "throttled": self.throttled, "filtered": self.filtered,
            "loss_ratio": round(self.loss_ratio, 6),
            "decode_errors": self.decode_errors,
            "enrich_misses": self.enrich_misses,
            "attached": list(self.attached),
            "unattached": [list(x) for x in self.unattached],
            "events_per_second": round(self.emitted / self.uptime, 2)
                                 if self.uptime > 0 else 0.0,
            "last_event_ts": self.last_event_ts,
            "last_error": self.last_error,
        }


@dataclass
class TierStatus:
    """Whether one tier can run here, and if not, what to do about it."""
    tier:      str
    available: bool
    reason:    str = ""            # why not, in operator language
    detail:    dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"tier": self.tier, "available": self.available,
                "reason": self.reason, "detail": dict(self.detail)}


@dataclass
class CapabilityReport:
    """What this machine can actually observe. The honest answer to 'are we
    protected?' — which is never a yes/no, it is a tier plus its gaps."""
    platform: str = ""
    selected: str = ""
    tiers:    list = field(default_factory=list)      # list[TierStatus]

    def status(self, tier: str) -> Optional[TierStatus]:
        for t in self.tiers:
            if t.tier == tier:
                return t
        return None

    @property
    def degraded(self) -> bool:
        """True when we are not running the best tier this platform supports."""
        return bool(self.selected) and self.selected != TIERS[0]

    def to_dict(self) -> dict:
        return {"platform": self.platform, "selected": self.selected,
                "degraded": self.degraded,
                "tiers": [t.to_dict() for t in self.tiers]}

    def render(self) -> str:
        lines = [f"sensor capability — platform {self.platform}, "
                 f"running tier '{self.selected or 'none'}'"
                 + ("  [DEGRADED]" if self.degraded else "")]
        for t in self.tiers:
            mark = "+" if t.available else "-"
            lines.append(f"  [{mark}] {t.tier:8s} "
                         + ("available" if t.available else t.reason))
            for k, v in sorted(t.detail.items()):
                lines.append(f"        {k}: {v}")
        return "\n".join(lines)


class Collector:
    """Base class. Subclasses implement ``_preflight``, ``_run`` and ``_shutdown``.

    The lifecycle is deliberately boring: ``start()`` never raises, ``stop()`` is
    idempotent, and a collector that failed to start reports why rather than
    leaving the caller to guess from a stack trace.
    """

    tier = "base"

    def __init__(self, on_event: Callable, *, host: str = "") -> None:
        import socket
        self._on_event = on_event
        self.host = host or socket.gethostname()
        self.health = CollectorHealth(tier=self.tier)
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    # -- to implement ---------------------------------------------------

    @classmethod
    def preflight(cls) -> TierStatus:
        """Can this tier run here? Must not raise and must not have side effects
        beyond cheap probing."""
        raise NotImplementedError

    def _run(self) -> None:
        raise NotImplementedError

    def _shutdown(self) -> None:
        pass

    # -- lifecycle ------------------------------------------------------

    def start(self) -> TierStatus:
        status = self.preflight()
        if not status.available:
            self.health.last_error = status.reason
            return status
        self._stop.clear()
        self.health.started_at = time.time()
        self.health.running = True
        self._thread = threading.Thread(target=self._guarded_run,
                                        name=f"valkyrie-sensor-{self.tier}",
                                        daemon=True)
        self._thread.start()
        return status

    def _guarded_run(self) -> None:
        try:
            self._run()
        except Exception as exc:                       # never take the agent down
            self.health.last_error = f"{type(exc).__name__}: {exc}"
        finally:
            self.health.running = False

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        try:
            self._shutdown()
        except Exception as exc:
            self.health.last_error = f"shutdown: {type(exc).__name__}: {exc}"
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self.health.running = False

    # -- emit -----------------------------------------------------------

    def _emit(self, event) -> None:
        """Deliver one normalized event. A slow or broken consumer must not
        stall collection, so consumer exceptions are counted, never propagated."""
        self.health.emitted += 1
        self.health.last_event_ts = event.ts
        try:
            self._on_event(event)
        except Exception as exc:
            self.health.last_error = f"consumer: {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Tier selection
# ---------------------------------------------------------------------------

def probe(force_tier: str = "") -> CapabilityReport:
    """Report which collector tiers this machine supports, and why not."""
    import platform as _platform
    rep = CapabilityReport(platform=f"{_platform.system().lower()}/"
                                    f"{_platform.machine()}")
    for tier in TIERS:
        cls = _tier_class(tier)
        if cls is None:
            rep.tiers.append(TierStatus(tier, False, "tier not implemented"))
            continue
        try:
            rep.tiers.append(cls.preflight())
        except Exception as exc:                      # a probe must never throw
            rep.tiers.append(TierStatus(tier, False,
                                        f"probe failed: {type(exc).__name__}: {exc}"))
    if force_tier:
        st = rep.status(force_tier)
        rep.selected = force_tier if (st and st.available) else ""
    else:
        for t in rep.tiers:
            if t.available:
                rep.selected = t.tier
                break
    return rep


def _tier_class(tier: str):
    if tier == "ebpf":
        try:
            from .ebpf_linux import EbpfCollector
            return EbpfCollector
        except Exception:
            return None
    if tier == "procfs":
        from .procfs import ProcfsProcessCollector
        return ProcfsProcessCollector
    return None


def create_collector(on_event: Callable, *, host: str = "", force_tier: str = "",
                     **kw):
    """Build the best available collector. Returns (collector, CapabilityReport).

    Returns ``(None, report)`` when no tier is available — the caller shows the
    report rather than crashing, because "we cannot collect here and this is
    why" is a legitimate, actionable state.
    """
    rep = probe(force_tier)
    if not rep.selected:
        return None, rep
    cls = _tier_class(rep.selected)
    return cls(on_event, host=host, **kw), rep


__all__ = ["CapabilityReport", "Collector", "CollectorHealth", "TIERS",
           "TierStatus", "create_collector", "probe"]
