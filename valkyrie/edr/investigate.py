"""Incident investigation.

Turns a raw incident (a pile of correlated detections) into an analyst-style
writeup: what happened, why it matters, and what to do about it.

The analyst is a **deterministic, fully-local heuristic** built from the
incident's own detections — severity rationale, observed MITRE techniques,
affected process/entities, a timeline digest, and concrete recommended response
actions. No network, no API key, nothing leaves the machine.
"""

from __future__ import annotations

from .schema import Incident, severity_rank


# Category -> plain-English "what this means" for the analyst.
_MEANING = {
    "firewall_ip":  "A process resolved a domain that pointed at an IP address "
                    "on a threat-intelligence blocklist — this is the strongest "
                    "signal of active malware or command-and-control traffic.",
    "intelligence": "Valkyrie's self-learning engine matched this against threat "
                    "behaviour it has learned on this machine.",
    "behavioral":   "The hostname looks algorithmically generated (high entropy), "
                    "a hallmark of malware domain-generation algorithms.",
    "doh_bypass":   "A process tried to tunnel its DNS over HTTPS to evade the "
                    "local filter — an active evasion attempt.",
    "anomaly":      "A process reached a destination outside its learned baseline "
                    "— unusual, though not necessarily malicious.",
    "tracker":      "Known advertising/tracking infrastructure was blocked — a "
                    "privacy signal rather than a compromise.",
}

# Category -> which response actions the analyst recommends, in priority order.
_RECOMMEND = {
    "firewall_ip":  ["isolate_host", "kill_process", "block_domain"],
    "intelligence": ["block_domain", "kill_process"],
    "behavioral":   ["block_domain"],
    "doh_bypass":   ["kill_process", "block_domain"],
    "anomaly":      ["block_domain"],
    "tracker":      ["block_domain"],
}


class Investigator:
    """Produces an investigation report for an incident."""

    def __init__(self, edr_store=None) -> None:
        self._store = edr_store

    # ------------------------------------------------------------------

    def investigate(self, incident: Incident, *, operator: str = "local") -> dict:
        """Return an investigation dict for ``incident`` (offline analyst)."""
        detections = []
        if self._store is not None:
            detections = self._store.list_detections(incident_id=incident.id, limit=200)

        report = self._offline_report(incident, detections)
        report["analyst"] = "offline"
        return report

    # ------------------------------------------------------------------
    # Heuristic analyst
    # ------------------------------------------------------------------

    def _offline_report(self, inc: Incident, detections: list) -> dict:
        cats = _distinct([d.category for d in detections]) or ([inc.category] if inc.category else [])
        techniques = _distinct([d.technique for d in detections if d.technique])
        entities = _distinct([d.entity for d in detections if d.entity]) or (
            [inc.entity] if inc.entity else [])

        meaning = " ".join(_MEANING.get(c, "") for c in cats).strip() or \
            "Correlated security detections were grouped into this incident."

        # Severity rationale.
        worst = inc.severity
        why_sev = {
            "critical": "Contains critical-severity detections — treat as an active compromise.",
            "high":     "High-severity detections present — likely malicious, act promptly.",
            "medium":   "Medium-severity — suspicious behaviour worth investigating.",
            "low":      "Low-severity — routine blocks (e.g. trackers); informational.",
            "info":     "Informational only.",
        }.get(worst, "")

        # Recommended actions, de-duplicated in priority order across categories.
        rec_actions: list[dict] = []
        seen = set()
        for c in cats:
            for act in _RECOMMEND.get(c, []):
                if act in seen:
                    continue
                seen.add(act)
                target = ""
                rationale = ""
                if act == "block_domain":
                    target = entities[0] if entities else ""
                    rationale = "Stop this endpoint from reaching the malicious domain."
                elif act == "kill_process":
                    target = str(inc.process_name and _first_pid(detections) or "")
                    rationale = f"Terminate the offending process ({inc.process_name or 'unknown'})."
                elif act == "isolate_host":
                    rationale = ("Network-contain this endpoint until triaged — this "
                                 "category indicates possible active C2.")
                rec_actions.append({"action": act, "target": target,
                                    "rationale": rationale})

        # Timeline digest — most recent first, capped.
        timeline = [
            {"timestamp": d.timestamp, "severity": d.severity,
             "title": d.title, "entity": d.entity, "source": d.source}
            for d in detections[:20]
        ]

        summary = (
            f"{inc.title}. {why_sev} {meaning} "
            f"{len(detections)} detection(s) observed"
            + (f" involving {inc.process_name}" if inc.process_name else "")
            + (f"; primary indicator: {entities[0]}." if entities else ".")
        ).strip()

        return {
            "incident_id":  inc.id,
            "severity":     worst,
            "status":       inc.status,
            "summary":      summary,
            "meaning":      meaning,
            "categories":   cats,
            "techniques":   techniques,
            "entities":     entities[:20],
            "process":      inc.process_name,
            "detection_count": len(detections),
            "timeline":     timeline,
            "recommended_actions": rec_actions,
        }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _distinct(items: list) -> list:
    out: list = []
    for x in items:
        if x and x not in out:
            out.append(x)
    return out


def _first_pid(detections: list) -> int:
    for d in detections:
        if d.process_pid:
            return d.process_pid
    return 0
