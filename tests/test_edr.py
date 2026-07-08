"""Tests for valkyrie/edr.py — endpoint process detection.

Feeds synthetic process records (no real processes spawned) and asserts each
rule fires correctly, that the first scan only primes the baseline, and that a
detection fires once per new PID.

Usage: python tests/test_edr.py
"""

import sys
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


print("Valkyrie EDR (endpoint detection) test")
print("=" * 50)

from valkyrie.edr import EDREngine, Detection

CLOCK = [1000.0]

# Mutable process table the injected source returns.
TABLE: list[dict] = []
detections: list[Detection] = []

edr = EDREngine(process_source=lambda: list(TABLE),
                on_detection=detections.append,
                clock=lambda: CLOCK[0])


def p(pid, name, path, ppid=100):
    return {"pid": pid, "name": name, "path": path, "ppid": ppid, "create_time": CLOCK[0]}


# ── Baseline priming ─────────────────────────────────────────────────────────
print("\n-- Baseline priming ----------------------------------")
TABLE[:] = [p(1, "explorer.exe", "c:\\windows\\explorer.exe")]
first = edr.scan_once()
check("first scan primes baseline, emits nothing", first == [] and not detections)

# ── Masquerade ───────────────────────────────────────────────────────────────
print("\n-- Masquerade detection ------------------------------")
TABLE.append(p(2, "svchost.exe", "c:\\users\\bob\\appdata\\roaming\\svchost.exe"))
d = edr.scan_once()
check("masquerade fires (system name, non-system path)",
      any(x.rule == "masquerade" and x.severity == "high" for x in d), str([x.rule for x in d]))

# A genuine svchost from System32 must NOT fire masquerade.
TABLE.append(p(3, "svchost.exe", "c:\\windows\\system32\\svchost.exe"))
d = edr.scan_once()
check("genuine system-path svchost does NOT fire masquerade",
      not any(x.rule == "masquerade" for x in d))

# ── Temp-exec ────────────────────────────────────────────────────────────────
print("\n-- Temp-exec detection -------------------------------")
TABLE.append(p(4, "invoice.exe", "c:\\users\\bob\\appdata\\local\\temp\\invoice.exe"))
d = edr.scan_once()
check("temp-exec fires for exe in Temp",
      any(x.rule == "temp_exec" for x in d), str([x.rule for x in d]))

# ── Suspicious name ──────────────────────────────────────────────────────────
print("\n-- Suspicious-name detection -------------------------")
TABLE.append(p(5, "mimikatz.exe", "c:\\tools\\mimikatz.exe"))
d = edr.scan_once()
check("suspicious offensive-tool name fires high",
      any(x.rule == "suspicious_name" and x.severity == "high" for x in d))

# ── Detection fires once per PID ─────────────────────────────────────────────
print("\n-- Once-per-PID ---------------------------------------")
before = len(detections)
d = edr.scan_once()   # nothing new
check("no new processes -> no new detections", len(detections) == before and d == [])

# ── Spawn burst ──────────────────────────────────────────────────────────────
print("\n-- Spawn-burst detection -----------------------------")
edr2 = EDREngine(process_source=lambda: list(TABLE2),
                 clock=lambda: CLOCK[0])
TABLE2 = [p(10, "cmd.exe", "c:\\windows\\system32\\cmd.exe")]
edr2.scan_once()   # prime
burst_hit = False
for i in range(10):
    TABLE2.append({"pid": 100 + i, "name": f"child{i}.exe",
                   "path": "c:\\x.exe", "ppid": 999, "create_time": CLOCK[0]})
    for x in edr2.scan_once():
        if x.rule == "spawn_burst":
            burst_hit = True
check("spawn-burst fires when a parent spawns many children fast", burst_hit)

# ── Clean process yields nothing ─────────────────────────────────────────────
print("\n-- Clean process --------------------------------------")
edr3 = EDREngine(process_source=lambda: list(T3), clock=lambda: CLOCK[0])
T3 = [p(1, "explorer.exe", "c:\\windows\\explorer.exe")]
edr3.scan_once()
T3.append(p(2, "chrome.exe", "c:\\program files\\google\\chrome\\chrome.exe", ppid=1))
d = edr3.scan_once()
check("ordinary signed-path app produces no detection", d == [], str([x.rule for x in d]))

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
