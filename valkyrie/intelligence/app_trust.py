"""AppTrustEngine — a zero-trust reputation score for every application.

This is the concrete implementation of the platform's Zero-Trust philosophy:

    Every application starts with zero trust.
    Trust is earned through observation.
    Applications receive increasing trust only after demonstrating
    consistent legitimate behaviour.
    Policies become more restrictive when behaviour changes.

The engine adds **no new sensing**. It is a coherence layer over the DNS-decision
stream Valkyrie already produces (the same ``Store.subscribe`` feed the dashboard
and the EDR engine consume), so it collects nothing new and sends nothing off the
machine. For each application (keyed by process name, the identity available in
the live stream) it maintains a single trust score in ``[0.0, 1.0]``:

  * a **clean allowed** event nudges trust UP with diminishing returns
    (``trust += reward * (1 - trust)``) — so trust asymptotes toward 1.0 and
    genuinely takes sustained clean behaviour to accumulate;
  * a **flagged** event subtracts a moderate penalty;
  * a **blocked / behavioral** event subtracts a large penalty — one block
    roughly halves an app's trust.

The asymmetry (earn slow, lose fast) is the point: it is hard to become trusted
and easy to stop being trusted, which is exactly "policies become more
restrictive when behaviour changes".

Trust is turned into a **tier** for consumers:

    untrusted  — score < observing threshold  (brand-new or recently misbehaving)
    observing  — earning trust, not there yet
    trusted    — score >= trusted threshold AND observed for >= the age gate

The age gate means a burst of clean lookups in a single minute can never
fast-track an app to "trusted" — trust is earned *over time*.

Persistence follows the BaselineLearner pattern exactly: state lives in the same
SQLite database as everything else (so zero-log RAM mode keeps it in RAM only),
writes are batched by a background flush thread, and nothing here ever raises
into the DNS hot path.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Optional

from ..config import (
    APP_TRUST_ALLOW_REWARD,
    APP_TRUST_BLOCK_PENALTY,
    APP_TRUST_FLAG_PENALTY,
    APP_TRUST_FLUSH_INTERVAL,
    APP_TRUST_MAX_TRACKED_DOMAINS,
    APP_TRUST_MIN_TRUST_AGE_SECONDS,
    APP_TRUST_OBSERVING_SCORE,
    APP_TRUST_TRUSTED_SCORE,
)

# Decisions the DNS pipeline can produce, bucketed by how they move trust.
_ADVERSE_BLOCK = ("blocked", "behavioral")
_ADVERSE_FLAG = ("flagged",)


def _now_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _identity(process_name: str) -> str:
    """Normalize a process name into a stable application identity.

    The live event stream carries the process *name* (not a full path or hash),
    so that is the identity granularity here. Empty / unknown names collapse to a
    single ``"<unknown>"`` bucket, which — being unattributable — never earns
    trust and is treated as untrusted by consumers.
    """
    name = (process_name or "").strip().lower()
    return name or "<unknown>"


class _AppProfile:
    """In-memory trust state for one application."""

    __slots__ = ("first_seen", "last_seen", "first_ts", "last_ts",
                 "allowed", "flagged", "blocked", "trust", "domains", "dirty")

    def __init__(self) -> None:
        self.first_seen: str = ""
        self.last_seen: str = ""
        self.first_ts: float = 0.0
        self.last_ts: float = 0.0
        self.allowed: int = 0
        self.flagged: int = 0
        self.blocked: int = 0
        self.trust: float = 0.0
        # Session-scoped distinct-destination set (breadth metric only; capped so
        # a busy host cannot grow it without bound, and NOT persisted).
        self.domains: set = set()
        self.dirty: bool = False


class AppTrustEngine:
    """Per-application zero-trust reputation, persisted in the Store's SQLite DB."""

    def __init__(self, store) -> None:
        self._store = store
        self._apps: dict[str, _AppProfile] = {}
        self._lock = threading.RLock()
        self._running = False
        self._flush_thread = threading.Thread(
            target=self._flush_loop, daemon=True, name="app-trust-flush"
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        self._init_schema()
        self._load()
        self._running = True
        # Learn passively from the final, committed DNS decision — the same feed
        # the EDR engine subscribes to. Keeps this fully decoupled from the DNS
        # decision path (which only ever *queries* trust, never updates it).
        self._store.subscribe(self._on_store_event)
        self._flush_thread.start()

    def stop(self) -> None:
        self._running = False
        try:
            self._store.unsubscribe(self._on_store_event)
        except Exception:
            pass
        self.flush()

    def _init_schema(self) -> None:
        conn = self._store.connection()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS app_trust (
                    app        TEXT PRIMARY KEY,
                    first_seen TEXT    NOT NULL DEFAULT '',
                    last_seen  TEXT    NOT NULL DEFAULT '',
                    first_ts   REAL    NOT NULL DEFAULT 0,
                    last_ts    REAL    NOT NULL DEFAULT 0,
                    allowed    INTEGER NOT NULL DEFAULT 0,
                    flagged    INTEGER NOT NULL DEFAULT 0,
                    blocked    INTEGER NOT NULL DEFAULT 0,
                    trust      REAL    NOT NULL DEFAULT 0
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _load(self) -> None:
        conn = self._store.connection()
        try:
            apps: dict[str, _AppProfile] = {}
            for r in conn.execute(
                "SELECT app, first_seen, last_seen, first_ts, last_ts, "
                "allowed, flagged, blocked, trust FROM app_trust"
            ):
                p = _AppProfile()
                p.first_seen = r[1]
                p.last_seen = r[2]
                p.first_ts = r[3]
                p.last_ts = r[4]
                p.allowed = r[5]
                p.flagged = r[6]
                p.blocked = r[7]
                p.trust = r[8]
                apps[r[0]] = p
        finally:
            conn.close()
        with self._lock:
            self._apps = apps

    # ------------------------------------------------------------------
    # Ingest (runs on the Store writer thread)
    # ------------------------------------------------------------------

    def _on_store_event(self, msg: dict) -> None:
        """Update the emitting app's trust from one committed DNS decision."""
        if not self._running or not isinstance(msg, dict) or msg.get("type") != "event":
            return
        try:
            event = msg.get("event") or {}
            self.observe(
                process_name=str(event.get("process_name", "")),
                decision=str(event.get("decision", "")),
                domain=str(event.get("domain", "")),
                timestamp=time.time(),
            )
        except Exception:
            # Trust accounting must never take down the writer thread.
            pass

    def observe(self, process_name: str, decision: str, domain: str = "",
                timestamp: Optional[float] = None) -> None:
        """Fold one decision into an application's trust score.

        Pure and side-effect-free beyond the in-memory profile (persistence is
        handled by the flush thread). Safe to call from any thread.
        """
        ts = time.time() if timestamp is None else timestamp
        app = _identity(process_name)
        with self._lock:
            p = self._apps.get(app)
            if p is None:
                p = _AppProfile()
                p.first_seen = _now_iso(ts)
                p.first_ts = ts
                self._apps[app] = p
            p.last_seen = _now_iso(ts)
            p.last_ts = ts

            if decision in _ADVERSE_BLOCK:
                p.blocked += 1
                p.trust = max(0.0, p.trust - APP_TRUST_BLOCK_PENALTY)
            elif decision in _ADVERSE_FLAG:
                p.flagged += 1
                p.trust = max(0.0, p.trust - APP_TRUST_FLAG_PENALTY)
            else:
                # Clean "allowed" (or any non-adverse) decision: diminishing gain.
                p.allowed += 1
                p.trust = min(1.0, p.trust + APP_TRUST_ALLOW_REWARD * (1.0 - p.trust))

            if domain and len(p.domains) < APP_TRUST_MAX_TRACKED_DOMAINS:
                p.domains.add(domain.lower().rstrip("."))
            p.dirty = True

    # ------------------------------------------------------------------
    # Query API (consumed by the DNS pipeline + dashboard)
    # ------------------------------------------------------------------

    def _tier(self, p: Optional[_AppProfile], now: float) -> str:
        """Derive the trust tier from score AND observation age."""
        if p is None:
            return "untrusted"           # never observed → zero trust
        if p.trust < APP_TRUST_OBSERVING_SCORE:
            return "untrusted"
        if p.trust >= APP_TRUST_TRUSTED_SCORE:
            age = now - (p.first_ts or now)
            if age >= APP_TRUST_MIN_TRUST_AGE_SECONDS:
                return "trusted"
            return "observing"           # score is there, but not yet earned over time
        return "observing"

    def tier(self, process_name: str) -> str:
        """Return the trust tier for an application: untrusted/observing/trusted."""
        now = time.time()
        app = _identity(process_name)
        with self._lock:
            return self._tier(self._apps.get(app), now)

    def assess(self, process_name: str) -> dict:
        """Full trust assessment for one application (for the dashboard / CLI)."""
        now = time.time()
        app = _identity(process_name)
        with self._lock:
            p = self._apps.get(app)
            if p is None:
                return {"app": app, "tier": "untrusted", "trust": 0.0,
                        "allowed": 0, "flagged": 0, "blocked": 0,
                        "distinct_domains": 0, "first_seen": "", "last_seen": "",
                        "age_seconds": 0.0}
            return {
                "app": app,
                "tier": self._tier(p, now),
                "trust": round(p.trust, 4),
                "allowed": p.allowed,
                "flagged": p.flagged,
                "blocked": p.blocked,
                "distinct_domains": len(p.domains),
                "first_seen": p.first_seen,
                "last_seen": p.last_seen,
                "age_seconds": round(max(0.0, now - (p.first_ts or now)), 1),
            }

    def report(self, limit: int = 100) -> list[dict]:
        """All tracked applications, least-trusted-first (highest concern first)."""
        with self._lock:
            apps = list(self._apps.keys())
        rows = [self.assess(app) for app in apps]
        rows.sort(key=lambda r: (r["trust"], -(r["flagged"] + r["blocked"])))
        return rows[:limit]

    def summary(self) -> dict:
        """Compact tier counts + concern list for the intelligence status view."""
        now = time.time()
        counts = {"untrusted": 0, "observing": 0, "trusted": 0}
        concern: list[dict] = []
        with self._lock:
            for app, p in self._apps.items():
                t = self._tier(p, now)
                counts[t] = counts.get(t, 0) + 1
                if p.blocked or p.flagged:
                    concern.append({"app": app, "tier": t,
                                    "trust": round(p.trust, 3),
                                    "flagged": p.flagged, "blocked": p.blocked})
        concern.sort(key=lambda r: (r["trust"], -(r["flagged"] + r["blocked"])))
        return {"tracked": sum(counts.values()), "tiers": counts,
                "top_concern": concern[:5]}

    def count(self) -> int:
        with self._lock:
            return len(self._apps)

    def reset(self) -> None:
        """Wipe all learned application trust (all apps return to zero trust)."""
        conn = self._store.connection()
        try:
            conn.execute("DELETE FROM app_trust")
            conn.commit()
        finally:
            conn.close()
        with self._lock:
            self._apps.clear()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def flush(self) -> int:
        """Write dirty profiles to SQLite.  Returns rows written."""
        with self._lock:
            dirty = [
                (app, p.first_seen, p.last_seen, p.first_ts, p.last_ts,
                 p.allowed, p.flagged, p.blocked, p.trust)
                for app, p in self._apps.items() if p.dirty
            ]
            for p in self._apps.values():
                p.dirty = False
        if not dirty:
            return 0
        try:
            conn = self._store.connection()
            try:
                conn.executemany(
                    "INSERT INTO app_trust"
                    "(app, first_seen, last_seen, first_ts, last_ts, "
                    " allowed, flagged, blocked, trust) "
                    "VALUES (?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(app) DO UPDATE SET "
                    "last_seen=excluded.last_seen, last_ts=excluded.last_ts, "
                    "allowed=excluded.allowed, flagged=excluded.flagged, "
                    "blocked=excluded.blocked, trust=excluded.trust",
                    dirty,
                )
                conn.commit()
            finally:
                conn.close()
        except Exception:
            return 0    # flush failures must never take down the pipeline
        return len(dirty)

    def _flush_loop(self) -> None:
        while self._running:
            time.sleep(APP_TRUST_FLUSH_INTERVAL)
            self.flush()

    # ------------------------------------------------------------------
    # Signal health (no silent failures — see PHASE 0)
    # ------------------------------------------------------------------

    def signal_health(self) -> list[dict]:
        return [{
            "signal": "app_reputation",
            "active": True,
            "note": (f"zero-trust; earns via clean events + observation age "
                     f">= {int(APP_TRUST_MIN_TRUST_AGE_SECONDS)}s, "
                     f"craters on block/flag (aggregation of existing signals)"),
        }]
