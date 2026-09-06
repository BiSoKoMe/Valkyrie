"""Procfs polling collector — the honest fallback tier.

This wraps the existing ``valkyrie.process_telemetry.ProcessCollector`` in the
sensor contract so that a machine which cannot run eBPF still collects
*something*, and — just as importantly — so that the agent can say out loud that
it is degraded.

It is retained rather than deleted on purpose. The alternative to a poller on a
locked-down container, an old kernel, or an unprivileged install is not "a
better sensor", it is no telemetry at all. What must never happen is a poller
quietly presenting itself as equivalent to kernel collection, so:

  * every event it produces is stamped ``CONF_INFERRED``, which the correlator
    weighs down when scoring an attack chain, and
  * the tier is reported in the capability output, so "we ran degraded" is on
    the record before an incident rather than discovered during one.

Known blind spots, stated plainly: processes that start and exit between polls
are missed entirely; the order of several execs within one PID is lost; a parent
that has already exited cannot be named. Those are not tuning problems, they are
what polling *is* — see ``ebpf_linux`` for the tier that does not have them.
"""

from __future__ import annotations

import time
from typing import Callable

from .base import Collector, TierStatus


class ProcfsProcessCollector(Collector):
    """Process-start collection by polling the process table."""

    tier = "procfs"

    def __init__(self, on_event: Callable, *, host: str = "",
                 interval: float = 2.0) -> None:
        super().__init__(on_event, host=host)
        self._interval = interval
        self._inner = None

    @classmethod
    def preflight(cls) -> TierStatus:
        try:
            import psutil  # noqa: F401
        except ImportError:
            return TierStatus(cls.tier, False,
                              "psutil not installed — pip install psutil")
        return TierStatus(cls.tier, True, "",
                          {"note": "polling: misses short-lived processes"})

    def _run(self) -> None:
        from ..process_telemetry import ProcessCollector
        from ..nyx.pipeline import from_telemetry_event

        def relay(te) -> None:
            ev = from_telemetry_event(te, self.host)
            if ev is None:
                self.health.decode_errors += 1
                return
            self._emit(ev)

        self._inner = ProcessCollector(relay, interval=self._interval)
        if not self._inner.available():
            self.health.last_error = "psutil unavailable at runtime"
            return
        self._inner.start()
        while not self._stop.is_set():
            time.sleep(0.2)

    def _shutdown(self) -> None:
        if self._inner is not None:
            try:
                self._inner.stop()
            finally:
                self._inner = None


__all__ = ["ProcfsProcessCollector"]
