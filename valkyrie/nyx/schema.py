"""NYX normalized event model — the lingua franca of the behavioral layer.

Valkyrie already has ``valkyrie/telemetry.py``: a deliberately minimal,
OCSF-inspired envelope that unified DNS, process and network signals. It did its
job, and it is still the wire shape the collectors emit.

It is not sufficient for *causal* detection. Detecting "Word spawned a script
host which touched credentials and then talked to a rare domain" requires four
things the minimal envelope does not carry:

  1. **Stable process identity.** PIDs are reused within minutes on a busy
     machine. A detector that keys on ``pid`` alone will happily stitch two
     unrelated processes into one "attack chain". Every process here gets a
     ``pkey`` derived from (host, pid, start time) — see ``process_key``.
  2. **Ancestry.** Not just ``ppid``, but enough to walk a lineage back to its
     root after the parent has already exited.
  3. **Trust attributes.** Signer, signature validity, integrity level and
     hash are what separate "powershell.exe ran" from "something claiming to be
     powershell.exe, unsigned, from %TEMP%, ran".
  4. **Identity context.** user, session and logon type — because the industry
     moved to identity-centric attacks and a purely process-shaped model cannot
     express "this ran as a different user than the session owner".

Design rules kept from the existing schema:

  * **Stdlib only, plain dataclasses, round-trippable.** Same reasons as before:
    one shape flows through the graph, the store, the WebSocket and the tests.
  * **Source-agnostic.** An ETW consumer, an eBPF probe and the current psutil
    poller all normalize into this. Detection content never learns where an
    event came from.
  * **Honest about confidence.** ``Event.confidence`` records how much the
    *collector* trusts its own data. A poller that inferred a parent after the
    fact says so, and correlation weights it lower. Silently presenting inferred
    data as observed data is how a platform earns distrust.

Privacy note: command lines are the single most sensitive field an endpoint
sensor collects (they routinely contain credentials, tokens and file paths).
``ProcessRef.cmdline`` is optional and may be left empty; ``cmdline_features``
derives the detection-relevant signal (length, entropy, encoding markers,
network indicators) *without* the text, so a deployment can run the full
detection content with command-line capture disabled.
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Event types — one small controlled vocabulary, deliberately coarse
# ---------------------------------------------------------------------------
#
# Detection content matches on these, never on a collector's native event ID.
# Adding a source must never add a type; it maps onto these or it is dropped
# loudly (see adapter.py).

EV_PROCESS_START = "process_start"
EV_PROCESS_STOP  = "process_stop"
EV_FILE_WRITE    = "file_write"
EV_FILE_READ     = "file_read"
EV_FILE_DELETE   = "file_delete"
EV_FILE_RENAME   = "file_rename"
EV_REGISTRY_SET  = "registry_set"
EV_MODULE_LOAD   = "module_load"
EV_NET_CONNECT   = "net_connect"
EV_NET_LISTEN    = "net_listen"
EV_DNS_QUERY     = "dns_query"
EV_AUTH          = "authentication"
EV_PRIV_CHANGE   = "privilege_change"
EV_SCRIPT_EXEC   = "script_exec"
EV_SERVICE_INSTALL = "service_install"
EV_TASK_REGISTER   = "task_register"

EVENT_TYPES = frozenset({
    EV_PROCESS_START, EV_PROCESS_STOP, EV_FILE_WRITE, EV_FILE_READ,
    EV_FILE_DELETE, EV_FILE_RENAME, EV_REGISTRY_SET, EV_MODULE_LOAD,
    EV_NET_CONNECT, EV_NET_LISTEN, EV_DNS_QUERY, EV_AUTH, EV_PRIV_CHANGE,
    EV_SCRIPT_EXEC, EV_SERVICE_INSTALL, EV_TASK_REGISTER,
})

# Integrity / privilege levels, ordered low → high. Windows names, mapped from
# Unix euid on other platforms so content stays portable.
INTEGRITY_LEVELS = ("untrusted", "low", "medium", "high", "system")
_INTEGRITY_RANK = {lvl: i for i, lvl in enumerate(INTEGRITY_LEVELS)}


def integrity_rank(level: str) -> int:
    """Numeric rank of an integrity level; unknown → medium (1 is not safe to
    assume, and treating unknown as *low* would manufacture escalation alerts)."""
    return _INTEGRITY_RANK.get(str(level).lower(), _INTEGRITY_RANK["medium"])


# Collector confidence in its own observation.
CONF_OBSERVED = "observed"    # the OS told us directly (ETW/eBPF/ES)
CONF_INFERRED = "inferred"    # reconstructed after the fact (a poller)
CONF_REPORTED = "reported"    # a third party asserted it


# ---------------------------------------------------------------------------
# Process identity
# ---------------------------------------------------------------------------

def process_key(host: str, pid: int, start_ts: float = 0.0) -> str:
    """Stable identity for one process instance.

    PID alone is *not* an identity: Linux wraps at 32768 by default and Windows
    reuses aggressively, so on a busy host the same PID belongs to several
    unrelated processes within an hour. Keying a behavior graph on PID therefore
    invents causal links that never existed — the classic way a home-grown EDR
    produces confident nonsense.

    Including the process start time (whole seconds — sub-second precision
    varies by collector and must not change the key) makes the key stable and
    collision-free in practice. When start time is unknown the key degrades to
    host:pid and callers can detect that via ``is_stable_key``.
    """
    if start_ts and start_ts > 0:
        return f"{host}:{int(pid)}:{int(start_ts)}"
    return f"{host}:{int(pid)}:?"


def is_stable_key(pkey: str) -> bool:
    """False when the key had no start time and may therefore alias a reused PID."""
    return not pkey.endswith(":?")


# ---------------------------------------------------------------------------
# Command-line features — detection signal without the sensitive text
# ---------------------------------------------------------------------------

_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{40,}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){24,}")
_URL     = re.compile(r"(?:https?://|ftp://|\\\\)[^\s\"']+", re.I)
_IPV4    = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Flags that mean "run this opaque thing" across the common script hosts.
_ENCODED_FLAGS = re.compile(
    r"(?:^|\s)[-/](?:e|ec|en|enc|encoded|encodedcommand)\b", re.I)
_HIDDEN_FLAGS = re.compile(
    r"(?:^|\s)[-/](?:w(?:indowstyle)?\s+hidden|nop|noprofile|noni|noninteractive)\b", re.I)
_DOWNLOAD_HINTS = re.compile(
    r"(?:downloadstring|downloadfile|invoke-webrequest|iwr\b|wget\b|curl\b|"
    r"bitstransfer|certutil\s+[-/]urlcache|invoke-expression|\biex\b)", re.I)


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits/char. ~4.0+ indicates encoded or random content.

    Used for encoded-payload detection and (elsewhere) DGA scoring. Empty input
    is 0.0 rather than an error — detection content must never raise on a field
    a collector left blank.
    """
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def cmdline_features(cmdline: str) -> dict:
    """Derive detection-relevant features from a command line.

    Returns a fixed-shape dict so content can rely on every key existing. The
    point of this function is that a deployment may capture features and discard
    the text: every rule in ``content.py`` is written against these features, so
    detection quality does not depend on retaining the most sensitive field on
    the endpoint.
    """
    cl = cmdline or ""
    longest_b64 = max((len(m.group(0)) for m in _B64_RUN.finditer(cl)), default=0)
    return {
        "length":        len(cl),
        "entropy":       round(shannon_entropy(cl), 3),
        "encoded_flag":  bool(_ENCODED_FLAGS.search(cl)),
        "hidden_flag":   bool(_HIDDEN_FLAGS.search(cl)),
        "download_hint": bool(_DOWNLOAD_HINTS.search(cl)),
        "has_url":       bool(_URL.search(cl)),
        "has_ip":        bool(_IPV4.search(cl)),
        "b64_run":       longest_b64,
        "hex_run":       bool(_HEX_RUN.search(cl)),
        "arg_count":     len(cl.split()) if cl else 0,
    }


# ---------------------------------------------------------------------------
# Process reference
# ---------------------------------------------------------------------------

@dataclass
class ProcessRef:
    """Everything known about the process that caused an event.

    Every field is optional because every collector is partial: an eBPF exec
    probe has the path and args but not the signature; a Windows security-log
    event has the user and logon type but not the hash. Content must degrade,
    never assume.
    """
    pid:        int = 0
    ppid:       int = 0
    name:       str = ""            # basename, lowercased by ``normalize``
    path:       str = ""            # full image path
    sha256:     str = ""
    signer:     str = ""            # certificate subject, "" if unsigned/unknown
    signed:     bool = False
    user:       str = ""
    session_id: str = ""
    integrity:  str = ""            # one of INTEGRITY_LEVELS
    start_ts:   float = 0.0
    cmdline:    str = ""            # optional; may be withheld by policy
    features:   dict = field(default_factory=dict)   # cmdline_features result

    def normalize(self) -> "ProcessRef":
        """Lowercase the name and backfill features from cmdline. Idempotent."""
        if self.name:
            self.name = self.name.strip().lower()
        elif self.path:
            self.name = self.path.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
        if self.cmdline and not self.features:
            self.features = cmdline_features(self.cmdline)
        return self

    def key(self, host: str) -> str:
        return process_key(host, self.pid, self.start_ts)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ProcessRef":
        allowed = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in (d or {}).items() if k in allowed})


# ---------------------------------------------------------------------------
# The event
# ---------------------------------------------------------------------------

@dataclass
class Event:
    """One normalized, causally-usable observation."""

    event_type: str                                  # EV_*
    ts:         float = field(default_factory=time.time)
    host:       str = "localhost"
    user:       str = ""
    actor:      ProcessRef = field(default_factory=ProcessRef)
    parent:     Optional[ProcessRef] = None          # when the collector knows it
    target:     dict = field(default_factory=dict)   # see TARGET KEYS below
    source:     str = ""                             # collector name
    confidence: str = CONF_OBSERVED
    seq:        int = 0                              # monotonic, per collector
    labels:     list = field(default_factory=list)
    fields:     dict = field(default_factory=dict)

    # TARGET KEYS — conventional, so content is portable across collectors:
    #   file/module: "path"          registry: "key", "value"
    #   network:     "ip", "port", "proto", "bytes_out", "bytes_in"
    #   dns:         "domain", "answer", "rcode"
    #   auth:        "account", "logon_type", "result", "source_ip"
    #   process:     "child" (a ProcessRef dict, on process_start)

    def __post_init__(self) -> None:
        self.actor.normalize()
        if self.parent is not None:
            self.parent.normalize()
        if not self.user and self.actor.user:
            self.user = self.actor.user

    # -- identity ----------------------------------------------------------

    @property
    def pkey(self) -> str:
        """Stable key of the acting process."""
        return self.actor.key(self.host)

    @property
    def parent_pkey(self) -> str:
        """Stable key of the parent, when the collector supplied one.

        Empty when unknown — the graph then resolves the parent from its own
        process table by PID, which is why that table tracks liveness.
        """
        if self.parent is None:
            return ""
        return self.parent.key(self.host)

    def target_str(self, *keys: str) -> str:
        """First non-empty target value among ``keys`` — the common lookup."""
        for k in keys:
            v = self.target.get(k)
            if v:
                return str(v)
        return ""

    # -- serialization -----------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "event_type": self.event_type,
            "ts":         self.ts,
            "host":       self.host,
            "user":       self.user,
            "actor":      self.actor.to_dict(),
            "parent":     self.parent.to_dict() if self.parent else None,
            "target":     dict(self.target),
            "source":     self.source,
            "confidence": self.confidence,
            "seq":        self.seq,
            "labels":     list(self.labels),
            "fields":     dict(self.fields),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        parent = d.get("parent")
        return cls(
            event_type = str(d.get("event_type", "")),
            ts         = float(d.get("ts", 0.0) or 0.0),
            host       = str(d.get("host", "localhost")),
            user       = str(d.get("user", "")),
            actor      = ProcessRef.from_dict(d.get("actor") or {}),
            parent     = ProcessRef.from_dict(parent) if parent else None,
            target     = dict(d.get("target") or {}),
            source     = str(d.get("source", "")),
            confidence = str(d.get("confidence", CONF_OBSERVED)),
            seq        = int(d.get("seq", 0) or 0),
            labels     = list(d.get("labels") or []),
            fields     = dict(d.get("fields") or {}),
        )


__all__ = [
    "CONF_INFERRED", "CONF_OBSERVED", "CONF_REPORTED",
    "EVENT_TYPES", "INTEGRITY_LEVELS",
    "EV_AUTH", "EV_DNS_QUERY", "EV_FILE_DELETE", "EV_FILE_READ",
    "EV_FILE_RENAME", "EV_FILE_WRITE", "EV_MODULE_LOAD", "EV_NET_CONNECT",
    "EV_NET_LISTEN", "EV_PRIV_CHANGE", "EV_PROCESS_START", "EV_PROCESS_STOP",
    "EV_REGISTRY_SET", "EV_SCRIPT_EXEC", "EV_SERVICE_INSTALL", "EV_TASK_REGISTER",
    "Event", "ProcessRef",
    "cmdline_features", "integrity_rank", "is_stable_key", "process_key",
    "shannon_entropy",
]
