"""Alerting — turn fleet state changes into operator notifications.

Generates alerts from device state and pushes them to pluggable delivery
sinks (console, webhook, or the stored list the console reads). Alert kinds:

  device_offline   a device hasn't heartbeated within the offline window
  threat_spike     a device's blocked-count jumped sharply vs its last report
  tamper           a device reported a tamper/integrity failure
  edr_detection    a high-severity endpoint detection was forwarded

De-duplication: the same (kind, device) alert is suppressed while it is still
within its cooldown, so a persistently-offline device produces one alert, not
one every evaluation. An injected clock makes all of this deterministic to test.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class Alert:
    kind: str
    severity: str            # "info" | "warning" | "critical"
    device_id: str
    message: str
    created_at: float
    meta: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "severity": self.severity,
                "device_id": self.device_id, "message": self.message,
                "created_at": self.created_at, "meta": self.meta}


def console_sink(console=None) -> Callable[[Alert], None]:
    def _sink(alert: Alert) -> None:
        line = f"[ALERT/{alert.severity}] {alert.kind}: {alert.message}"
        if console:
            colour = {"critical": "red", "warning": "yellow"}.get(alert.severity, "cyan")
            console.print(f"[{colour}]{line}[/{colour}]")
        else:
            print(line)
    return _sink


def webhook_sink(url: str, timeout: float = 5.0) -> Callable[[Alert], None]:
    """POST each alert as JSON to a webhook (Slack-compatible 'text' + full
    payload). Failures are swallowed — a down webhook must not break the
    control plane."""
    import urllib.request

    def _sink(alert: Alert) -> None:
        body = json.dumps({
            "text": f"[{alert.severity}] {alert.kind}: {alert.message}",
            "alert": alert.to_dict(),
        }).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=timeout).close()
        except Exception:
            pass
    return _sink


class AlertManager:
    def __init__(self, sinks: Optional[list] = None,
                 offline_after: float = 90.0,
                 spike_min: int = 50, spike_factor: float = 3.0,
                 cooldown: float = 300.0,
                 clock: Optional[Callable[[], float]] = None,
                 max_recent: int = 500) -> None:
        self._sinks = list(sinks or [])
        self._offline_after = offline_after
        self._spike_min = spike_min
        self._spike_factor = spike_factor
        self._cooldown = cooldown
        self._now = clock or time.time
        self._max_recent = max_recent
        self._recent: list[Alert] = []
        self._last_fired: dict[str, float] = {}       # (kind|device) -> time
        self._last_blocked: dict[str, int] = {}       # device -> last blocked count
        self._offline_state: dict[str, bool] = {}     # device -> was offline
        self._lock = threading.RLock()

    def add_sink(self, sink: Callable[[Alert], None]) -> None:
        self._sinks.append(sink)

    # ------------------------------------------------------------------

    def raise_alert(self, kind: str, severity: str, device_id: str,
                    message: str, meta: Optional[dict] = None) -> Optional[Alert]:
        """Emit an alert unless an identical (kind, device) alert is still in
        cooldown. Returns the Alert if emitted, else None (suppressed)."""
        key = f"{kind}|{device_id}"
        now = self._now()
        with self._lock:
            last = self._last_fired.get(key, -1e18)
            if now - last < self._cooldown:
                return None
            self._last_fired[key] = now
            alert = Alert(kind=kind, severity=severity, device_id=device_id,
                          message=message, created_at=now, meta=meta or {})
            self._recent.append(alert)
            if len(self._recent) > self._max_recent:
                self._recent = self._recent[-self._max_recent:]
        for sink in list(self._sinks):
            try:
                sink(alert)
            except Exception:
                pass
        return alert

    def observe_heartbeat(self, device_id: str, counts: dict) -> Optional[Alert]:
        """Call on each heartbeat. Fires a threat_spike alert if the blocked
        count jumped sharply vs this device's previous report."""
        blocked = int((counts or {}).get("blocked", 0))
        with self._lock:
            prev = self._last_blocked.get(device_id)
            self._last_blocked[device_id] = blocked
            self._offline_state[device_id] = False   # it just checked in
        if prev is not None and blocked >= self._spike_min and blocked >= prev * self._spike_factor:
            return self.raise_alert(
                "threat_spike", "warning", device_id,
                f"blocked count jumped {prev} -> {blocked}",
                {"prev": prev, "now": blocked})
        return None

    def evaluate_offline(self, devices: list) -> list:
        """Given the current device list (each with last_seen), fire a
        device_offline alert the first time a device crosses the threshold."""
        now = self._now()
        out = []
        for d in devices:
            did = d.get("device_id", "")
            last_seen = d.get("last_seen", 0) or 0
            offline = last_seen > 0 and (now - last_seen) > self._offline_after
            with self._lock:
                was = self._offline_state.get(did, False)
                self._offline_state[did] = offline
            if offline and not was:
                a = self.raise_alert("device_offline", "warning", did,
                                     f"device '{d.get('label', did)}' went offline",
                                     {"last_seen": last_seen})
                if a:
                    out.append(a)
        return out

    def recent(self, limit: int = 100) -> list:
        with self._lock:
            return [a.to_dict() for a in self._recent[-limit:]][::-1]
