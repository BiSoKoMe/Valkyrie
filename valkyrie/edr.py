"""Endpoint detection — process & executable monitoring.

Extends Valkyrie's visibility beyond DNS/network to the endpoint itself: it
watches process creation and flags the classic tells of something malicious
running locally, independent of whether that process ever makes a DNS query.

Detection rules (each is a pure function of a process record, so they are unit
testable without spawning anything):
  - masquerade      a system-process NAME (svchost.exe, lsass.exe, ...) running
                    from a NON-system path — a textbook malware disguise.
  - temp_exec       an executable running from a user-writable temp/download
                    dir (Temp, AppData\\Local\\Temp, Downloads, /tmp).
  - suspicious_name a known offensive-tooling / LOLBin-abuse name.
  - spawn_burst     one parent spawning many children in a short window
                    (script/dropper behaviour) — stateful across scans.

The engine diffs each scan against the set of PIDs it has already seen, so a
rule only fires once per new process. Detections are handed to an on_detection
callback (wire it to the alert system). The process source is injectable — the
default enumerates via psutil; tests feed synthetic records.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .config import SYSTEM_PROCESSES

# Directories an executable has no business running from in normal operation.
_TEMP_MARKERS = (
    "\\temp\\", "\\tmp\\", "/tmp/", "\\appdata\\local\\temp\\",
    "\\downloads\\", "\\windows\\temp\\",
)

# Names strongly associated with offensive tooling / credential theft. Small,
# deliberately high-signal set — matched on the bare exe name, case-insensitive.
_SUSPICIOUS_NAMES = {
    "mimikatz.exe", "psexec.exe", "psexesvc.exe", "nc.exe", "ncat.exe",
    "netcat.exe", "rubeus.exe", "cobaltstrike.exe", "beacon.exe",
    "lazagne.exe", "procdump.exe", "wce.exe", "secretsdump.exe",
}

# Expected on-disk locations for genuine Windows system binaries.
_SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\")

_SPAWN_BURST_WINDOW = 10.0   # seconds
_SPAWN_BURST_COUNT  = 8      # children within the window to flag


@dataclass
class Detection:
    rule: str
    severity: str          # "low" | "medium" | "high"
    pid: int
    name: str
    path: str
    reason: str

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "pid": self.pid,
                "name": self.name, "path": self.path, "reason": self.reason}


def _default_process_source() -> list[dict]:
    """Enumerate live processes via psutil. Returns records shaped like the
    synthetic ones the rules consume."""
    try:
        import psutil
    except ImportError:
        return []
    out = []
    for p in psutil.process_iter(["pid", "name", "exe", "ppid", "create_time"]):
        try:
            info = p.info
            out.append({
                "pid":  info.get("pid") or 0,
                "name": (info.get("name") or "").lower(),
                "path": (info.get("exe") or "").lower(),
                "ppid": info.get("ppid") or 0,
                "create_time": info.get("create_time") or 0.0,
            })
        except Exception:
            continue
    return out


class EDREngine:
    def __init__(self, process_source: Optional[Callable[[], list]] = None,
                 on_detection: Optional[Callable[[Detection], None]] = None,
                 clock: Optional[Callable[[], float]] = None,
                 interval: float = 5.0) -> None:
        self._source = process_source or _default_process_source
        self._on_detection = on_detection
        self._now = clock or time.time
        self._interval = interval
        self._seen_pids: set[int] = set()
        self._spawns: dict[int, list[float]] = {}   # ppid -> child create times
        self._primed = False
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Rules (pure — one process record in, Optional[Detection] out)
    # ------------------------------------------------------------------

    @staticmethod
    def _rule_masquerade(proc: dict) -> Optional[Detection]:
        name = (proc.get("name") or "").lower()
        path = (proc.get("path") or "").lower()
        if name in SYSTEM_PROCESSES and path and not any(d in path for d in _SYSTEM_DIRS):
            return Detection("masquerade", "high", proc.get("pid", 0), name, path,
                             f"system process name '{name}' running from non-system path")
        return None

    @staticmethod
    def _rule_temp_exec(proc: dict) -> Optional[Detection]:
        path = (proc.get("path") or "").lower()
        if path and any(m in path for m in _TEMP_MARKERS):
            return Detection("temp_exec", "medium", proc.get("pid", 0),
                             proc.get("name", ""), path,
                             "executable running from a user-writable temp/download dir")
        return None

    @staticmethod
    def _rule_suspicious_name(proc: dict) -> Optional[Detection]:
        name = (proc.get("name") or "").lower()
        if name in _SUSPICIOUS_NAMES:
            return Detection("suspicious_name", "high", proc.get("pid", 0), name,
                             proc.get("path", ""), f"known offensive-tooling name '{name}'")
        return None

    def _rule_spawn_burst(self, proc: dict) -> Optional[Detection]:
        ppid = proc.get("ppid") or 0
        if not ppid:
            return None
        now = self._now()
        with self._lock:
            times = self._spawns.setdefault(ppid, [])
            times.append(now)
            # keep only the window
            self._spawns[ppid] = [t for t in times if now - t <= _SPAWN_BURST_WINDOW]
            count = len(self._spawns[ppid])
        if count >= _SPAWN_BURST_COUNT:
            return Detection("spawn_burst", "medium", ppid, proc.get("name", ""),
                             proc.get("path", ""),
                             f"parent pid {ppid} spawned {count} children in "
                             f"{_SPAWN_BURST_WINDOW:.0f}s")
        return None

    def _evaluate(self, proc: dict) -> list[Detection]:
        out = []
        for rule in (self._rule_masquerade, self._rule_temp_exec,
                     self._rule_suspicious_name, self._rule_spawn_burst):
            try:
                d = rule(proc)
            except Exception:
                d = None
            if d is not None:
                out.append(d)
        return out

    # ------------------------------------------------------------------
    # Scan / lifecycle
    # ------------------------------------------------------------------

    def scan_once(self) -> list[Detection]:
        """One detection pass over NEW processes since the last scan.

        The very first scan only primes the baseline (so we don't alert on
        every process already running at startup); detections begin on the
        second scan onward."""
        procs = self._source() or []
        detections: list[Detection] = []
        current_pids = set()
        new_procs = []
        for proc in procs:
            pid = proc.get("pid") or 0
            current_pids.add(pid)
            if pid not in self._seen_pids:
                new_procs.append(proc)
        self._seen_pids = current_pids

        if not self._primed:
            self._primed = True
            return []   # baseline only

        for proc in new_procs:
            for d in self._evaluate(proc):
                detections.append(d)
                if self._on_detection is not None:
                    try:
                        self._on_detection(d)
                    except Exception:
                        pass
        return detections

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="edr")
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _loop(self) -> None:
        while self._running:
            try:
                self.scan_once()
            except Exception:
                pass
            slept = 0.0
            while self._running and slept < self._interval:
                time.sleep(0.5)
                slept += 0.5
