"""Tests for valkyrie/intel_feed.py — curated threat-intel scoring.

Covers source-trust weighting, multi-source corroboration, TTL aging (via an
injected clock), pruning, and persistence round-trip.

Usage: python tests/test_intel_feed.py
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


print("Valkyrie curated threat-intel test")
print("=" * 50)

from valkyrie.intel_feed import ThreatIntelStore

# Controllable clock so TTL aging is deterministic.
CLOCK = [1_000_000.0]
store = ThreatIntelStore(clock=lambda: CLOCK[0])

# ── Trust weighting ──────────────────────────────────────────────────────────
print("\n-- Source trust weighting ----------------------------")
store.add("evil.example", "malware", "curated-internal", confidence=1.0)
# A realistic single community report: trust 0.5 * confidence 0.8 = 0.4,
# deliberately below the 0.5 block threshold so one mediocre source alone
# can't block — it needs corroboration (tested below).
store.add("weak.example", "malware", "community", confidence=0.8)
s_strong = store.score("evil.example")
s_weak = store.score("weak.example")
check("high-trust source scores near its trust ceiling", 0.9 <= s_strong <= 1.0, f"{s_strong}")
check("low-trust source scores lower", s_weak < s_strong, f"{s_weak} vs {s_strong}")
check("high-trust indicator is malicious at 0.5", store.is_malicious("evil.example"))
check("single low-trust obs below 0.5 threshold", not store.is_malicious("weak.example"),
      f"score={s_weak}")

# ── Corroboration ────────────────────────────────────────────────────────────
print("\n-- Multi-source corroboration ------------------------")
store.add("corrob.example", "phishing", "community", confidence=1.0)
one = store.score("corrob.example")
store.add("corrob.example", "phishing", "phishtank", confidence=1.0)
two = store.score("corrob.example")
store.add("corrob.example", "phishing", "abuse.ch", confidence=1.0)
three = store.score("corrob.example")
check("two independent sources beat one", two > one, f"{two} vs {one}")
check("three beat two (corroboration compounds)", three > two, f"{three} vs {two}")
check("corroborated indicator becomes malicious", store.is_malicious("corrob.example"))
check("explain() reports corroboration count",
      store.explain("corrob.example")["corroboration"] == 3)

# ── Chatty source can't stack its own weight ─────────────────────────────────
print("\n-- Same source re-observation is idempotent ----------")
store.add("chatty.example", "malware", "community", confidence=0.6)
first = store.score("chatty.example")
for _ in range(10):
    store.add("chatty.example", "malware", "community", confidence=0.6)
after = store.score("chatty.example")
check("re-observing from same source does not inflate score",
      abs(after - first) < 1e-9, f"{first} -> {after}")

# ── TTL aging ────────────────────────────────────────────────────────────────
print("\n-- TTL aging -----------------------------------------")
store.add("expiring.example", "malware", "curated-internal", confidence=1.0, ttl_seconds=100)
check("fresh indicator is malicious", store.is_malicious("expiring.example"))
CLOCK[0] += 50
check("still live before TTL", store.is_malicious("expiring.example"))
CLOCK[0] += 60   # now 110s elapsed, past the 100s TTL
check("aged out after TTL -> score 0", store.score("expiring.example") == 0.0)
check("aged indicator no longer malicious", not store.is_malicious("expiring.example"))

# ── Prune ────────────────────────────────────────────────────────────────────
print("\n-- Prune ---------------------------------------------")
removed = store.prune()
check("prune removes the aged observation", removed >= 1, f"removed={removed}")
check("pruned indicator gone from stats",
      "expiring.example" not in [i for i in store._iocs])

# ── Bulk ingest + persistence ────────────────────────────────────────────────
print("\n-- Bulk ingest + persistence -------------------------")
n = store.ingest_feed("abuse.ch", ["a.bad", "b.bad", {"indicator": "c.bad", "confidence": 0.9}])
check("ingest_feed returns count", n == 3)
check("bulk indicator is scored", store.score("c.bad") > 0)

with tempfile.TemporaryDirectory() as tmp:
    snap = Path(tmp) / "intel.json"
    store.save(snap)
    store2 = ThreatIntelStore(clock=lambda: CLOCK[0])
    loaded = store2.load(snap)
    check("persistence round-trip loads observations", loaded > 0)
    check("reloaded score matches original",
          abs(store2.score("corrob.example") - store.score("corrob.example")) < 1e-9)

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
