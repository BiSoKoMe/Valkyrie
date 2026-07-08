"""Curated threat-intelligence store.

A step up from a flat public blocklist: indicators (domains / IPs) carry
structured metadata — source, category, per-observation confidence, and a
TTL — and the store combines multiple sources into a single score.

What makes this "curated" rather than a raw feed dump:
  - Per-source TRUST weights: a high-trust curated feed counts for more than
    an anonymous community list.
  - CORROBORATION: the same indicator seen by several independent sources
    scores higher than one source alone (noisy-OR combination).
  - AGING: every observation has a TTL; expired observations stop counting,
    so stale intel decays out instead of blocking forever.
  - A single scored decision: score(indicator) -> 0..1, is_malicious() gates
    on a threshold.

Pure in-memory + optional JSON snapshot; an injectable clock makes aging
testable. No network here — feed fetching is the caller's job; this is the
scoring/curation layer those feeds pour into.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

# Default trust weight applied to a source's stated confidence. Tune per
# deployment; an unknown source falls back to _DEFAULT_TRUST.
SOURCE_TRUST: dict[str, float] = {
    "valkyrie-learned":   0.9,   # this machine's own confirmed blocks
    "curated-internal":   0.95,
    "abuse.ch":           0.85,
    "spamhaus":           0.85,
    "phishtank":          0.7,
    "community":          0.5,
}
_DEFAULT_TRUST = 0.5


@dataclass
class _Observation:
    source: str
    category: str
    confidence: float     # 0..1 as stated by the source
    first_seen: float
    last_seen: float
    expires_at: float     # absolute epoch; <=now means aged out


class ThreatIntelStore:
    def __init__(self, clock: Optional[Callable[[], float]] = None,
                 source_trust: Optional[dict] = None) -> None:
        self._now = clock or time.time
        self._trust = dict(SOURCE_TRUST)
        if source_trust:
            self._trust.update(source_trust)
        # indicator -> {source -> _Observation}  (one row per source, updated
        # on re-observation so a chatty source can't stack its own weight)
        self._iocs: dict[str, dict[str, _Observation]] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------

    def add(self, indicator: str, category: str, source: str,
            confidence: float = 0.8, ttl_seconds: float = 30 * 86400) -> None:
        ind = _norm(indicator)
        if not ind:
            return
        conf = max(0.0, min(1.0, float(confidence)))
        now = self._now()
        with self._lock:
            bucket = self._iocs.setdefault(ind, {})
            existing = bucket.get(source)
            first = existing.first_seen if existing else now
            bucket[source] = _Observation(
                source=source, category=category, confidence=conf,
                first_seen=first, last_seen=now, expires_at=now + ttl_seconds,
            )

    def ingest_feed(self, source: str, records: list, category: str = "malware",
                    confidence: float = 0.8, ttl_seconds: float = 30 * 86400) -> int:
        """Bulk-ingest indicators from one source. `records` is a list of
        strings, or of dicts with keys indicator/category/confidence."""
        n = 0
        for rec in records or []:
            if isinstance(rec, dict):
                ind = rec.get("indicator", "")
                self.add(ind, rec.get("category", category), source,
                         rec.get("confidence", confidence), ttl_seconds)
            else:
                self.add(str(rec), category, source, confidence, ttl_seconds)
            n += 1
        return n

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def score(self, indicator: str) -> float:
        """Combined 0..1 maliciousness score across all non-expired sources.

        Noisy-OR over each source's (trust * confidence): independent sources
        corroborate, so two mediocre sources can outweigh one strong source,
        and no single source can exceed its own trust ceiling."""
        ind = _norm(indicator)
        now = self._now()
        with self._lock:
            bucket = self._iocs.get(ind)
            if not bucket:
                return 0.0
            product = 1.0
            any_live = False
            for obs in bucket.values():
                if obs.expires_at <= now:
                    continue
                any_live = True
                weight = self._trust.get(obs.source, _DEFAULT_TRUST)
                effective = max(0.0, min(1.0, weight * obs.confidence))
                product *= (1.0 - effective)
            return (1.0 - product) if any_live else 0.0

    def is_malicious(self, indicator: str, threshold: float = 0.5) -> bool:
        return self.score(indicator) >= threshold

    def explain(self, indicator: str) -> dict:
        """Score + the live sources behind it (for a console / audit view)."""
        ind = _norm(indicator)
        now = self._now()
        with self._lock:
            bucket = self._iocs.get(ind, {})
            live = [
                {"source": o.source, "category": o.category,
                 "confidence": o.confidence,
                 "trust": self._trust.get(o.source, _DEFAULT_TRUST)}
                for o in bucket.values() if o.expires_at > now
            ]
        return {"indicator": ind, "score": round(self.score(ind), 4),
                "sources": live, "corroboration": len(live)}

    # ------------------------------------------------------------------
    # Maintenance / persistence
    # ------------------------------------------------------------------

    def prune(self) -> int:
        """Drop aged-out observations (and now-empty indicators). Returns the
        number of observations removed."""
        now = self._now()
        removed = 0
        with self._lock:
            for ind in list(self._iocs.keys()):
                bucket = self._iocs[ind]
                for src in list(bucket.keys()):
                    if bucket[src].expires_at <= now:
                        del bucket[src]
                        removed += 1
                if not bucket:
                    del self._iocs[ind]
        return removed

    def stats(self) -> dict:
        now = self._now()
        with self._lock:
            live_iocs = 0
            live_obs = 0
            for bucket in self._iocs.values():
                live = [o for o in bucket.values() if o.expires_at > now]
                if live:
                    live_iocs += 1
                    live_obs += len(live)
            return {"indicators": live_iocs, "observations": live_obs,
                    "sources": len({o.source for b in self._iocs.values() for o in b.values()})}

    def save(self, path: Path) -> None:
        with self._lock:
            data = {
                ind: [vars(o) for o in bucket.values()]
                for ind, bucket in self._iocs.items()
            }
        Path(path).write_text(json.dumps(data), encoding="utf-8")

    def load(self, path: Path) -> int:
        p = Path(path)
        if not p.exists():
            return 0
        data = json.loads(p.read_text(encoding="utf-8"))
        n = 0
        with self._lock:
            for ind, obs_list in data.items():
                bucket = self._iocs.setdefault(ind, {})
                for o in obs_list:
                    bucket[o["source"]] = _Observation(**o)
                    n += 1
        return n


def _norm(indicator: str) -> str:
    return str(indicator or "").strip().rstrip(".").lower()
