#!/usr/bin/env python3
"""Application trust engine — zero-trust per-application reputation (ADR-0015).

Covers the scoring model (earn-slow / lose-fast asymmetry), the observation-age
gate on the 'trusted' tier, persistence round-trip, the live Store.subscribe
learning path, and the opt-in DNS-pipeline enforcement (flagged→blocked for
untrusted apps only, never touching an 'allowed' decision).
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from valkyrie import config
from valkyrie.store import Store, DnsEvent
from valkyrie.intelligence.app_trust import AppTrustEngine, _identity

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def _fresh_store() -> tuple[Store, Path]:
    db = Path(tempfile.mktemp(suffix=".db"))
    store = Store(db_path=db)
    store.start()
    return store, db


def main() -> int:
    print("\n=== application trust engine ===\n")

    # ------------------------------------------------------------------
    print("[1] Identity normalization")
    _check("empty → <unknown>", _identity("") == "<unknown>")
    _check("None → <unknown>", _identity(None) == "<unknown>")
    _check("case/space normalized", _identity("  Chrome.EXE ") == "chrome.exe")

    # ------------------------------------------------------------------
    print("\n[2] Zero trust by default")
    store, db = _fresh_store()
    eng = AppTrustEngine(store)
    eng.start()
    _check("never-seen app is untrusted", eng.tier("never.exe") == "untrusted")
    a = eng.assess("never.exe")
    _check("never-seen trust is 0.0", a["trust"] == 0.0)
    _check("never-seen counts zero", a["allowed"] == 0 and a["blocked"] == 0)

    # ------------------------------------------------------------------
    print("\n[3] Trust is earned slowly (diminishing returns)")
    t_prev = 0.0
    gains = []
    for i in range(60):
        eng.observe("good.exe", "allowed", f"cdn{i % 4}.example.com")
        t = eng.assess("good.exe")["trust"]
        gains.append(t - t_prev)
        t_prev = t
    _check("trust rose above observing threshold",
           eng.assess("good.exe")["trust"] >= config.APP_TRUST_OBSERVING_SCORE)
    _check("per-event gain shrinks as trust grows", gains[-1] < gains[0])
    _check("trust never exceeds 1.0", eng.assess("good.exe")["trust"] <= 1.0)
    _check("distinct-domain breadth tracked",
           eng.assess("good.exe")["distinct_domains"] == 4)

    # ------------------------------------------------------------------
    print("\n[4] Observation-age gate blocks fast-track to 'trusted'")
    # Score is already high, but the app was first seen seconds ago.
    hi = eng.assess("good.exe")
    _check("high score but young → observing (not trusted)",
           hi["trust"] >= config.APP_TRUST_TRUSTED_SCORE and hi["tier"] == "observing")
    # Backdate first_seen past the age gate → now it may be trusted.
    with eng._lock:
        eng._apps["good.exe"].first_ts = time.time() - (config.APP_TRUST_MIN_TRUST_AGE_SECONDS + 10)
    _check("high score + aged → trusted", eng.tier("good.exe") == "trusted")

    # ------------------------------------------------------------------
    print("\n[5] Asymmetry — trust is lost fast (lose-fast)")
    before = eng.assess("good.exe")["trust"]
    eng.observe("good.exe", "flagged", "sketchy.example.com")
    after_flag = eng.assess("good.exe")["trust"]
    eng.observe("good.exe", "blocked", "evil.example.com")
    after_block = eng.assess("good.exe")["trust"]
    _check("flag penalty applied", after_flag == max(0.0, before - config.APP_TRUST_FLAG_PENALTY))
    _check("block penalty is larger than flag penalty",
           (before - after_block) > (before - after_flag))
    _check("block penalty >= configured", (after_flag - after_block) >= config.APP_TRUST_BLOCK_PENALTY - 1e-9)

    # A single block should drop a MAXED-OUT app out of the trusted tier.
    eng.observe("maxed.exe", "allowed")
    with eng._lock:
        eng._apps["maxed.exe"].trust = 1.0
        eng._apps["maxed.exe"].first_ts = time.time() - (config.APP_TRUST_MIN_TRUST_AGE_SECONDS + 10)
    _check("maxed app is trusted", eng.tier("maxed.exe") == "trusted")
    eng.observe("maxed.exe", "blocked", "c2.evil")
    _check("one block drops trusted→not-trusted", eng.tier("maxed.exe") != "trusted")

    # ------------------------------------------------------------------
    print("\n[6] Never raises on odd input")
    try:
        eng.observe(None, "allowed")            # type: ignore[arg-type]
        eng.observe("x", "totally-made-up-decision")
        eng.observe("x", "")
        _check("tolerates None/blank/unknown decisions", True)
    except Exception as exc:
        _check(f"tolerates odd input (raised {exc})", False)

    # ------------------------------------------------------------------
    print("\n[7] Persistence round-trip")
    eng.observe("persist.exe", "allowed")
    eng.observe("persist.exe", "blocked", "bad.com")
    wrote = eng.flush()
    _check("flush wrote dirty rows", wrote > 0)
    eng.stop()
    store.stop()

    store2 = Store(db_path=db)
    store2.start()
    eng2 = AppTrustEngine(store2)
    eng2.start()
    r = eng2.assess("persist.exe")
    _check("counts survived restart", r["allowed"] == 1 and r["blocked"] == 1)
    _check("trust survived restart", r["trust"] == eng2.assess("persist.exe")["trust"])
    eng2.stop()
    store2.stop()
    os.unlink(db)

    # ------------------------------------------------------------------
    print("\n[8] Live learning through the real Store fan-out")
    store, db = _fresh_store()
    eng = AppTrustEngine(store)
    eng.start()
    for i in range(30):
        store.log(DnsEvent.now(domain=f"a{i % 3}.example.com", decision="allowed",
                               process_name="browser.exe", process_pid=1,
                               process_path="", reason=""))
    store.log(DnsEvent.now(domain="c2.evil", decision="blocked",
                           process_name="malware.exe", process_pid=2,
                           process_path="", reason="blocklist"))
    # Wait for the writer thread to commit + fan out (bounded poll).
    deadline = time.time() + 5.0
    while time.time() < deadline and eng.assess("browser.exe")["allowed"] < 30:
        time.sleep(0.05)
    _check("clean app accrued trust from live stream",
           eng.assess("browser.exe")["trust"] > 0.0)
    _check("clean app left the untrusted tier",
           eng.tier("browser.exe") != "untrusted")
    _check("blocking app stayed untrusted",
           eng.tier("malware.exe") == "untrusted")
    summ = eng.summary()
    _check("summary tallies tiers", summ["tracked"] == 2)
    _check("summary surfaces the concern app",
           any(c["app"] == "malware.exe" for c in summ["top_concern"]))
    rep = eng.report()
    _check("report is least-trusted-first", rep[0]["app"] == "malware.exe")
    eng.stop()
    store.stop()
    os.unlink(db)

    # ------------------------------------------------------------------
    print("\n[9] Opt-in DNS enforcement (flagged→blocked, untrusted only)")
    import valkyrie.dns_interceptor as di
    from valkyrie.dns_interceptor import DNSInterceptor

    itc = object.__new__(DNSInterceptor)
    itc._debug = False

    class _FakeIntel:
        def __init__(self, tier): self._t = tier
        def app_trust_tier(self, name): return self._t

    saved = di.APP_TRUST_ENFORCE
    try:
        # Default OFF → no change even for untrusted + flagged.
        di.APP_TRUST_ENFORCE = False
        itc._intelligence = _FakeIntel("untrusted")
        d, *_ = itc._apply_app_trust("flagged", "anomaly", 0.4, "anomaly", "x.exe")
        _check("enforcement OFF is a no-op", d == "flagged")

        # ON → untrusted + flagged escalates to blocked.
        di.APP_TRUST_ENFORCE = True
        d, reason, susp, cat = itc._apply_app_trust("flagged", "anomaly", 0.4, "anomaly", "x.exe")
        _check("ON: untrusted flagged → blocked", d == "blocked")
        _check("ON: reason mentions app-trust", "app-trust" in reason)
        _check("ON: category relabelled app_trust", cat == "app_trust")

        # ON → an 'allowed' decision is NEVER touched (cannot break software).
        d, *_ = itc._apply_app_trust("allowed", "", 0.0, "", "x.exe")
        _check("ON: allowed stays allowed (never breaks working apps)", d == "allowed")

        # ON → a trusted app's flagged verdict is left as flagged.
        itc._intelligence = _FakeIntel("trusted")
        d, *_ = itc._apply_app_trust("flagged", "anomaly", 0.4, "anomaly", "x.exe")
        _check("ON: trusted flagged stays flagged", d == "flagged")

        # ON but no intelligence wired → no-op (never raises).
        itc._intelligence = None
        d, *_ = itc._apply_app_trust("flagged", "anomaly", 0.4, "anomaly", "x.exe")
        _check("ON: no intelligence → no-op", d == "flagged")
    finally:
        di.APP_TRUST_ENFORCE = saved

    # ------------------------------------------------------------------
    print("\n[10] Zero-log RAM mode keeps trust in RAM only")
    ram = Store(ram_uri="file:apptrust_test_ram?mode=memory&cache=shared")
    ram.start()
    reng = AppTrustEngine(ram)
    reng.start()
    reng.observe("ram.exe", "allowed")
    _check("engine works in RAM mode", reng.assess("ram.exe")["allowed"] == 1)
    _check("store reports RAM mode", ram.is_ram_mode() is True)
    _check("RAM DB has zero on-disk size", ram.db_size_bytes() == 0)
    reng.stop()
    ram.stop()

    # ------------------------------------------------------------------
    print("\n" + "=" * 48)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
