"""Server-side device registry for the fleet control plane.

A small SQLite table of enrolled devices and their last reported status.
Security-relevant invariant: this store NEVER holds a usable device token —
only sha256(token). A dump of fleet.db does not let an attacker impersonate a
device.

Thread-safe: a single connection guarded by a lock (write volume is tiny —
one row-update per device per heartbeat interval).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional


_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id     TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL,
    label         TEXT NOT NULL,
    org           TEXT NOT NULL DEFAULT '',
    platform      TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    enrolled_at   REAL NOT NULL,
    last_seen     REAL NOT NULL DEFAULT 0,
    last_status   TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS policies (
    org           TEXT PRIMARY KEY,
    bundle        TEXT NOT NULL,
    updated_at    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    command_id    TEXT PRIMARY KEY,
    device_id     TEXT NOT NULL,
    bundle        TEXT NOT NULL,
    queued_at     REAL NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',   -- pending | done
    result        TEXT NOT NULL DEFAULT '{}',
    reported_at   REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cmd_device ON commands(device_id, status);
CREATE TABLE IF NOT EXISTS operators (
    name          TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL,
    role          TEXT NOT NULL,
    orgs          TEXT NOT NULL DEFAULT '[]',
    created_at    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_op_hash ON operators(token_hash);
CREATE TABLE IF NOT EXISTS audit (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    actor         TEXT NOT NULL,
    action        TEXT NOT NULL,
    target        TEXT NOT NULL DEFAULT '',
    org           TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS telemetry (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT NOT NULL,
    ts            REAL NOT NULL,
    domain        TEXT NOT NULL DEFAULT '',
    decision      TEXT NOT NULL DEFAULT '',
    process       TEXT NOT NULL DEFAULT '',
    category      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tel_device ON telemetry(device_id, id);
"""

# Per-device cap on stored telemetry rows — opt-in event logs are bounded so a
# chatty (or hostile) agent can't grow the DB without limit.
_TELEMETRY_CAP = 5000


class FleetStore:
    def __init__(self, db_path: Path) -> None:
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after the first release to pre-existing DBs.
        `CREATE TABLE IF NOT EXISTS` won't add a column to an older table, so
        an `org`-less registry from an earlier version is upgraded here."""
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(devices)")}
        if "org" not in cols:
            self._conn.execute("ALTER TABLE devices ADD COLUMN org TEXT NOT NULL DEFAULT ''")

    # ------------------------------------------------------------------

    def add_device(self, device_id: str, token_hash: str, label: str,
                   platform: str, agent_version: str, org: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO devices "
                "(device_id, token_hash, label, org, platform, agent_version, "
                " enrolled_at, last_seen, last_status) "
                "VALUES (?,?,?,?,?,?,?,0,'{}')",
                (device_id, token_hash, label, org, platform, agent_version, time.time()),
            )
            self._conn.commit()

    def org_for(self, device_id: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT org FROM devices WHERE device_id=?", (device_id,)
            ).fetchone()
        return row["org"] if row else None

    def token_hash_for(self, device_id: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT token_hash FROM devices WHERE device_id=?", (device_id,)
            ).fetchone()
        return row["token_hash"] if row else None

    def record_status(self, device_id: str, status: dict, agent_version: str = "") -> bool:
        """Update a device's last_seen + last_status. Returns False if unknown."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET last_seen=?, last_status=?, agent_version=? "
                "WHERE device_id=?",
                (time.time(), json.dumps(status)[:20000],
                 agent_version or "", device_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_device(self, device_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE device_id=?", (device_id,)
            ).fetchone()
        return self._row_to_public(row) if row else None

    def list_devices(self, org: Optional[str] = None) -> list[dict]:
        with self._lock:
            if org is None:
                rows = self._conn.execute(
                    "SELECT * FROM devices ORDER BY label").fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM devices WHERE org=? ORDER BY label", (org,)).fetchall()
        return [self._row_to_public(r) for r in rows]

    # ------------------------------------------------------------------
    # Policy persistence (per org)
    # ------------------------------------------------------------------

    def set_policy(self, org: str, bundle_json: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO policies (org, bundle, updated_at) VALUES (?,?,?)",
                (org, bundle_json, time.time()),
            )
            self._conn.commit()

    def get_policy(self, org: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT bundle FROM policies WHERE org=?", (org,)).fetchone()
        return row["bundle"] if row else None

    # ------------------------------------------------------------------
    # Response command queue
    # ------------------------------------------------------------------

    def queue_command(self, command_id: str, device_id: str, bundle_json: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO commands "
                "(command_id, device_id, bundle, queued_at, status, result, reported_at) "
                "VALUES (?,?,?,?, 'pending', '{}', 0)",
                (command_id, device_id, bundle_json, time.time()),
            )
            self._conn.commit()

    def pending_commands(self, device_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT command_id, bundle FROM commands "
                "WHERE device_id=? AND status='pending' ORDER BY queued_at",
                (device_id,)).fetchall()
        return [{"command_id": r["command_id"], "bundle": r["bundle"]} for r in rows]

    def complete_command(self, command_id: str, device_id: str, result_json: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE commands SET status='done', result=?, reported_at=? "
                "WHERE command_id=? AND device_id=?",
                (result_json[:10000], time.time(), command_id, device_id))
            self._conn.commit()
            return cur.rowcount > 0

    def command_history(self, device_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT command_id, status, result, queued_at, reported_at "
                "FROM commands WHERE device_id=? ORDER BY queued_at DESC LIMIT 100",
                (device_id,)).fetchall()
        out = []
        for r in rows:
            try:
                result = json.loads(r["result"])
            except (ValueError, TypeError):
                result = {}
            out.append({"command_id": r["command_id"], "status": r["status"],
                        "result": result, "queued_at": r["queued_at"],
                        "reported_at": r["reported_at"]})
        return out

    def remove_device(self, device_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM devices WHERE device_id=?", (device_id,)
            )
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Operators (RBAC) + audit trail
    # ------------------------------------------------------------------

    def add_operator(self, name: str, token_hash: str, role: str, orgs_json: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO operators "
                "(name, token_hash, role, orgs, created_at) VALUES (?,?,?,?,?)",
                (name, token_hash, role, orgs_json, time.time()))
            self._conn.commit()

    def operator_by_hash(self, token_hash: str):
        with self._lock:
            return self._conn.execute(
                "SELECT name, role, orgs FROM operators WHERE token_hash=?",
                (token_hash,)).fetchone()

    def remove_operator(self, name: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM operators WHERE name=?", (name,))
            self._conn.commit()
            return cur.rowcount > 0

    def add_audit(self, ts: float, actor: str, action: str,
                  target: str, org: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit (ts, actor, action, target, org, detail) "
                "VALUES (?,?,?,?,?,?)",
                (ts, actor, action, target, org, detail[:2000]))
            self._conn.commit()

    def audit_entries(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, actor, action, target, org, detail "
                "FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Opt-in telemetry (event-level logs)
    # ------------------------------------------------------------------

    def add_telemetry(self, device_id: str, events: list) -> int:
        n = 0
        with self._lock:
            for e in events or []:
                if not isinstance(e, dict):
                    continue
                self._conn.execute(
                    "INSERT INTO telemetry (device_id, ts, domain, decision, process, category) "
                    "VALUES (?,?,?,?,?,?)",
                    (device_id, float(e.get("ts", 0) or 0),
                     str(e.get("domain", ""))[:255], str(e.get("decision", ""))[:32],
                     str(e.get("process", ""))[:128], str(e.get("category", ""))[:64]))
                n += 1
            # enforce per-device cap: delete oldest beyond _TELEMETRY_CAP
            self._conn.execute(
                "DELETE FROM telemetry WHERE device_id=? AND id NOT IN "
                "(SELECT id FROM telemetry WHERE device_id=? ORDER BY id DESC LIMIT ?)",
                (device_id, device_id, _TELEMETRY_CAP))
            self._conn.commit()
        return n

    def device_events(self, device_id: str, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, domain, decision, process, category FROM telemetry "
                "WHERE device_id=? ORDER BY id DESC LIMIT ?", (device_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_public(row: sqlite3.Row) -> dict:
        """Row -> API dict. token_hash is intentionally NEVER exposed."""
        try:
            status = json.loads(row["last_status"])
        except (ValueError, TypeError):
            status = {}
        return {
            "device_id":     row["device_id"],
            "label":         row["label"],
            "org":           row["org"],
            "platform":      row["platform"],
            "agent_version": row["agent_version"],
            "enrolled_at":   row["enrolled_at"],
            "last_seen":     row["last_seen"],
            "status":        status,
        }
