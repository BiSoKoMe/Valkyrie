"""Tests for valkyrie/fleet/alerts.py + controller alert integration.

Covers dedup/cooldown, threat-spike on heartbeat, device-offline transition
(fires once), tamper + EDR-detection alerts, and a recorder sink receiving
delivered alerts. Injected clock throughout.

Usage: python tests/test_alerts.py
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  + [PASS]  {label}")
    else:
        FAIL += 1
        print(f"  X [FAIL]  {label}" + (f"  ({detail})" if detail else ""))


print("Valkyrie alerting test")
print("=" * 50)

from valkyrie.fleet.alerts import AlertManager

CLOCK = [1000.0]
delivered = []
am = AlertManager(sinks=[delivered.append], offline_after=90, spike_min=50,
                  spike_factor=3.0, cooldown=300, clock=lambda: CLOCK[0])

# ── raise + dedup ────────────────────────────────────────────────────────────
print("\n-- Raise + dedup -------------------------------------")
a1 = am.raise_alert("device_offline", "warning", "dev1", "offline")
check("first alert is emitted", a1 is not None and len(delivered) == 1)
a2 = am.raise_alert("device_offline", "warning", "dev1", "offline again")
check("duplicate within cooldown is suppressed", a2 is None and len(delivered) == 1)
CLOCK[0] += 301
a3 = am.raise_alert("device_offline", "warning", "dev1", "offline later")
check("same alert after cooldown fires again", a3 is not None and len(delivered) == 2)
a4 = am.raise_alert("device_offline", "warning", "dev2", "other device")
check("same kind different device is independent", a4 is not None)

# ── threat spike on heartbeat ────────────────────────────────────────────────
print("\n-- Threat spike --------------------------------------")
am.observe_heartbeat("dev3", {"blocked": 20})    # baseline, no prev -> no alert
n0 = len(delivered)
am.observe_heartbeat("dev3", {"blocked": 25})    # small rise, under spike_min/factor
check("modest rise does not alert", len(delivered) == n0)
spike = am.observe_heartbeat("dev3", {"blocked": 200})   # 25 -> 200, >=50 and >=3x
check("sharp blocked-count jump fires threat_spike",
      spike is not None and spike.kind == "threat_spike")

# ── offline transition fires once ────────────────────────────────────────────
print("\n-- Offline transition --------------------------------")
CLOCK[0] = 10000.0
devs = [{"device_id": "d9", "label": "pc9", "last_seen": 10000.0 - 200}]  # 200s > 90
fired = am.evaluate_offline(devs)
check("crossing offline threshold fires once", len(fired) == 1)
fired2 = am.evaluate_offline(devs)   # still offline
check("staying offline does not re-fire", fired2 == [])
# device comes back, then goes offline again AFTER the cooldown elapses.
# (Within the cooldown, a flapping device is intentionally suppressed to
#  avoid alert storms — so we advance past it before expecting a re-fire.)
devs[0]["last_seen"] = 10000.0
am.observe_heartbeat("d9", {"blocked": 0})          # marks online again
CLOCK[0] += 400                                       # > 300s cooldown
devs[0]["last_seen"] = CLOCK[0] - 200
refired = am.evaluate_offline(devs)
check("going offline again after cooldown fires again", len(refired) == 1)

# ── recent() ordering ────────────────────────────────────────────────────────
print("\n-- Recent list ---------------------------------------")
r = am.recent(limit=5)
check("recent() returns dicts, newest first",
      r and isinstance(r[0], dict) and r[0]["created_at"] >= r[-1]["created_at"])

# ── controller integration (heartbeat spike + tamper + EDR forward) ──────────
print("\n-- Controller integration ----------------------------")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from valkyrie.fleet.store import FleetStore
from valkyrie.fleet.controller import FleetController
from valkyrie.fleet.protocol import EnrollmentRequest, Heartbeat

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    store = FleetStore(Path(tmp) / "f.db")
    cam = AlertManager(offline_after=90, spike_min=50, spike_factor=3.0,
                       clock=lambda: CLOCK[0])
    ctl = FleetController(store, enroll_token="tok", policy_public_key_hex="x",
                          alert_manager=cam)
    dev = ctl.enroll(EnrollmentRequest(enroll_token="tok", label="pc"))

    ctl.heartbeat(dev.device_id, dev.device_token, Heartbeat(counts={"blocked": 10}))
    ctl.heartbeat(dev.device_id, dev.device_token, Heartbeat(counts={"blocked": 500}))
    spike_alerts = [a for a in cam.recent() if a["kind"] == "threat_spike"]
    check("heartbeat spike raises a controller alert", len(spike_alerts) >= 1)

    ctl.heartbeat(dev.device_id, dev.device_token,
                  Heartbeat(counts={"blocked": 500}, components={"integrity": False}))
    check("integrity=False heartbeat raises a tamper alert",
          any(a["kind"] == "tamper" for a in cam.recent()))

    res = ctl.report_detection(dev.device_id, dev.device_token,
                               {"rule": "masquerade", "severity": "high",
                                "pid": 4, "name": "svchost.exe", "reason": "x"})
    check("forwarded high-sev EDR detection raises a critical alert",
          res["alerted"] and any(a["kind"] == "edr_detection" and a["severity"] == "critical"
                                 for a in cam.recent()))
    store.close()

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
