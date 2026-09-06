"""Valkyrie sensor — kernel-grade telemetry collection.

The layer beneath NYX. NYX can only reason about what this sees, so the quality
of everything above depends on the tier running here.

    ebpf     sched_process_exec / sched_process_exit tracepoints via CO-RE.
             Real-time and ordered: no missed short-lived processes, and the
             parent is resolvable at event time.
    procfs   the existing psutil poller, retained as the documented fallback.

``create_collector`` picks the best tier the machine supports and returns a
capability report explaining what was chosen and why the others were not. The
report is not decoration: a degraded tier is a coverage gap, and an operator
needs it on the record before an incident, not during one.

Collected events are ``valkyrie.nyx.schema.Event`` — the same shape the whole
behavioral layer already speaks — so a collector plugs straight into
``NyxPipeline`` with no adapter.
"""

from .base import (
    CapabilityReport, Collector, CollectorHealth, TIERS, TierStatus,
    create_collector, probe,
)

__all__ = ["CapabilityReport", "Collector", "CollectorHealth", "TIERS",
           "TierStatus", "create_collector", "probe"]
