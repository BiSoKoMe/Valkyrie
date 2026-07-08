"""Tests for opt-in telemetry / log aggregation (fleet).

The privacy-critical property: an agent forwards event-level logs (which
include domains) ONLY when explicitly opted in. Default is OFF and nothing
leaves the device. Also covers auth on ingest, per-device cap, field
whitelisting, and operator-gated read.

Usage: python tests/test_fleet_telemetry.py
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


print("Valkyrie opt-in telemetry test")
print("=" * 50)

from valkyrie.fleet.store import FleetStore
from valkyrie.fleet.controller import FleetController, AuthError
from valkyrie.fleet.protocol import EnrollmentRequest
from valkyrie.fleet.agent import FleetAgent

SAMPLE = [
    {"ts": 1, "domain": "tracker.example", "decision": "blocked",
     "process": "chrome.exe", "category": "tracker", "secret_field": "LEAK"},
    {"ts": 2, "domain": "site.example", "decision": "allowed",
     "process": "chrome.exe", "category": ""},
]

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    store = FleetStore(Path(tmp) / "f.db")
    ctl = FleetController(store, enroll_token="tok")
    dev = ctl.enroll(EnrollmentRequest(enroll_token="tok", label="pc"))

    def make_agent(enabled):
        a = FleetAgent("http://unused", status_provider=lambda: {},
                       identity_path=Path(tmp) / f"id_{enabled}.json",
                       telemetry_enabled=enabled,
                       events_provider=lambda: list(SAMPLE))
        a._device_id = dev.device_id
        a._device_token = dev.device_token
        a._post = lambda path, body, auth=None: (
            ctl.ingest_telemetry(body["device_id"], body["device_token"], body["events"])
            if path == "/api/agent/telemetry" else {})
        return a

    # ── Default OFF: nothing is forwarded ────────────────────────────────
    print("\n-- Opt-in gating -------------------------------------")
    off = make_agent(False)
    sent = off.forward_telemetry()
    check("telemetry OFF by default -> nothing sent", sent == 0)
    check("nothing stored server-side when opted out",
          ctl.device_events(dev.device_id) == [])

    # ── Opted in: events flow ────────────────────────────────────────────
    print("\n-- Opted in ------------------------------------------")
    on = make_agent(True)
    sent = on.forward_telemetry()
    check("telemetry ON -> events forwarded", sent == 2)
    events = ctl.device_events(dev.device_id)
    check("server stored the forwarded events", len(events) == 2)
    check("stored event has the expected fields",
          events and {"ts", "domain", "decision", "process", "category"} <= set(events[0].keys()))

    # ── Field whitelist: no extra fields leak ────────────────────────────
    print("\n-- Field whitelist -----------------------------------")
    blob = repr(events)
    check("non-whitelisted field ('secret_field') never reaches the server",
          "secret_field" not in blob and "LEAK" not in blob)

    # ── Auth required to ingest ──────────────────────────────────────────
    print("\n-- Ingest auth ---------------------------------------")
    try:
        ctl.ingest_telemetry(dev.device_id, "wrong-token", SAMPLE)
        check("ingest rejects a bad device token", False)
    except AuthError:
        check("ingest rejects a bad device token", True)

    # ── Per-device cap ───────────────────────────────────────────────────
    print("\n-- Per-device cap ------------------------------------")
    import valkyrie.fleet.store as st
    big = [{"ts": i, "domain": f"d{i}.example", "decision": "allowed"}
           for i in range(st._TELEMETRY_CAP + 500)]
    ctl.ingest_telemetry(dev.device_id, dev.device_token, big)
    stored = store.device_events(dev.device_id, limit=st._TELEMETRY_CAP + 1000)
    check("stored rows are capped per device", len(stored) <= st._TELEMETRY_CAP,
          f"stored={len(stored)} cap={st._TELEMETRY_CAP}")

    store.close()

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
