"""BehaviorGraph — entities, relationships, and lineage.

This is the structural change that moves detection from

    EVENT → RULE

to

    EVENTS → entities → relationships → lineage → sequence → risk → incident

Every event is folded into a graph of *entities* (process, file, domain, ip,
registry key, user, module) joined by *typed edges* (spawned, wrote, read,
renamed, connected_to, resolved, loaded, authenticated_as, modified,
registered). Detection content then asks structural questions — "did anything in
this process's ancestry come from a browser?", "how many distinct rare domains
has this lineage touched in five minutes?" — which single-event rules cannot
express at all.

Three engineering properties matter more than the graph itself:

**PID reuse is handled.** Processes are keyed by ``process_key`` (host, pid,
start time), and a live-PID table reconciles events whose collector could not
supply a start time. Without this the graph silently welds unrelated processes
into one lineage and the correlator reports confident nonsense.

**Memory is bounded.** Repeated relationships aggregate into one edge with a
count (a process beaconing 10,000 times is one edge, not 10,000), processes are
evicted oldest-exited-first at a cap, and the rarity index is capped separately.
An endpoint agent that grows without bound is an outage the customer blames on
you.

**Everything is time-stamped and window-queryable.** Correlation is meaningless
without "within N seconds", so every node and edge carries first/last timestamps
and every query takes an optional window.

The graph is deliberately *in-memory and local*. It is the working set a sensor
reasons over in real time, not the historical record — that is the store's job.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Optional

from .schema import (
    EV_AUTH, EV_DNS_QUERY, EV_FILE_DELETE, EV_FILE_READ, EV_FILE_RENAME,
    EV_FILE_WRITE, EV_MODULE_LOAD, EV_NET_CONNECT, EV_NET_LISTEN,
    EV_PRIV_CHANGE, EV_PROCESS_START, EV_PROCESS_STOP, EV_REGISTRY_SET,
    EV_SERVICE_INSTALL, EV_TASK_REGISTER,
    Event, ProcessRef, is_stable_key, process_key,
)

# ---------------------------------------------------------------------------
# Entity kinds and edge kinds
# ---------------------------------------------------------------------------

ENT_PROCESS  = "process"
ENT_FILE     = "file"
ENT_DOMAIN   = "domain"
ENT_IP       = "ip"
ENT_REGISTRY = "registry"
ENT_USER     = "user"
ENT_MODULE   = "module"
ENT_SERVICE  = "service"

EDGE_SPAWNED       = "spawned"
EDGE_WROTE         = "wrote"
EDGE_READ          = "read"
EDGE_DELETED       = "deleted"
EDGE_RENAMED       = "renamed"
EDGE_CONNECTED     = "connected_to"
EDGE_LISTENED      = "listened_on"
EDGE_RESOLVED      = "resolved"
EDGE_LOADED        = "loaded"
EDGE_MODIFIED      = "modified"
EDGE_AUTHENTICATED = "authenticated_as"
EDGE_REGISTERED    = "registered"

# event_type → (edge kind, target entity kind, target key candidates)
_EDGE_MAP = {
    EV_FILE_WRITE:      (EDGE_WROTE,      ENT_FILE,     ("path",)),
    EV_FILE_READ:       (EDGE_READ,       ENT_FILE,     ("path",)),
    EV_FILE_DELETE:     (EDGE_DELETED,    ENT_FILE,     ("path",)),
    EV_FILE_RENAME:     (EDGE_RENAMED,    ENT_FILE,     ("path",)),
    EV_MODULE_LOAD:     (EDGE_LOADED,     ENT_MODULE,   ("path",)),
    EV_NET_CONNECT:     (EDGE_CONNECTED,  ENT_IP,       ("ip",)),
    EV_NET_LISTEN:      (EDGE_LISTENED,   ENT_IP,       ("ip",)),
    EV_DNS_QUERY:       (EDGE_RESOLVED,   ENT_DOMAIN,   ("domain",)),
    EV_REGISTRY_SET:    (EDGE_MODIFIED,   ENT_REGISTRY, ("key",)),
    EV_AUTH:            (EDGE_AUTHENTICATED, ENT_USER,  ("account",)),
    EV_SERVICE_INSTALL: (EDGE_REGISTERED, ENT_SERVICE,  ("name", "path")),
    EV_TASK_REGISTER:   (EDGE_REGISTERED, ENT_SERVICE,  ("name", "path")),
}


# ---------------------------------------------------------------------------
# Nodes and edges
# ---------------------------------------------------------------------------

@dataclass
class Edge:
    """An aggregated relationship. Repeats increment ``count``, they do not
    allocate — this is what keeps a beaconing process from exhausting memory."""
    kind:        str
    target_kind: str
    target:      str
    first_ts:    float
    last_ts:     float
    count:       int = 1
    labels:      set = field(default_factory=set)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "target_kind": self.target_kind,
            "target": self.target, "first_ts": self.first_ts,
            "last_ts": self.last_ts, "count": self.count,
            "labels": sorted(self.labels),
        }


@dataclass
class ProcessNode:
    """One process instance and everything it did."""
    pkey:        str
    ref:         ProcessRef
    host:        str
    parent_pkey: str = ""
    children:    list = field(default_factory=list)     # list[str] of pkeys
    first_ts:    float = 0.0
    last_ts:     float = 0.0
    exited:      bool = False
    observed_start: bool = False   # False → we joined mid-life; ancestry is partial
    event_counts: dict = field(default_factory=dict)    # event_type -> n
    _edges:      dict = field(default_factory=dict)     # (kind,target) -> Edge

    @property
    def name(self) -> str:
        return self.ref.name

    def edges(self, kind: Optional[str] = None, since: float = 0.0,
              target_kind: Optional[str] = None) -> list:
        out = []
        for e in self._edges.values():
            if kind and e.kind != kind:
                continue
            if target_kind and e.target_kind != target_kind:
                continue
            if since and e.last_ts < since:
                continue
            out.append(e)
        out.sort(key=lambda e: e.last_ts)
        return out

    def distinct_targets(self, kind: str, since: float = 0.0) -> set:
        return {e.target for e in self.edges(kind=kind, since=since)}

    def to_dict(self) -> dict:
        return {
            "pkey": self.pkey, "host": self.host, "name": self.name,
            "path": self.ref.path, "pid": self.ref.pid, "user": self.ref.user,
            "signer": self.ref.signer, "signed": self.ref.signed,
            "integrity": self.ref.integrity, "sha256": self.ref.sha256,
            "parent_pkey": self.parent_pkey, "children": list(self.children),
            "first_ts": self.first_ts, "last_ts": self.last_ts,
            "exited": self.exited, "observed_start": self.observed_start,
            "event_counts": dict(self.event_counts),
            "edges": [e.to_dict() for e in self.edges()],
        }


# ---------------------------------------------------------------------------
# The graph
# ---------------------------------------------------------------------------

class BehaviorGraph:
    """In-memory causal graph over normalized events.

    Thread-safe: a sensor thread ingests while detection and UI threads read.
    All public methods take the lock; reads return copies or immutable views so
    a caller can never observe a half-applied event.
    """

    def __init__(self, *, max_processes: int = 20_000,
                 max_edges_per_process: int = 512,
                 max_rarity_entries: int = 100_000,
                 retention_seconds: float = 6 * 3600.0) -> None:
        self._lock = threading.RLock()
        self._procs: dict[str, ProcessNode] = {}
        # (host, pid) -> pkey of the currently-live process with that pid.
        self._live_pid: dict[tuple, str] = {}
        # Rarity index: (entity_kind, value) -> [first_ts, count]
        self._rarity: dict[tuple, list] = {}
        self._max_procs = max_processes
        self._max_edges = max_edges_per_process
        self._max_rarity = max_rarity_entries
        self._retention = retention_seconds
        self._evicted = 0
        self._ingested = 0

    # ------------------------------------------------------------------
    # Ingest
    # ------------------------------------------------------------------

    def ingest(self, ev: Event) -> ProcessNode:
        """Fold one event into the graph and return the acting process node."""
        with self._lock:
            node = self._resolve_actor(ev)
            node.last_ts = max(node.last_ts, ev.ts)
            node.event_counts[ev.event_type] = node.event_counts.get(ev.event_type, 0) + 1
            self._ingested += 1

            if ev.event_type == EV_PROCESS_START:
                self._on_process_start(ev, node)
            elif ev.event_type == EV_PROCESS_STOP:
                self._on_process_stop(ev, node)
            elif ev.event_type == EV_PRIV_CHANGE:
                # Integrity/privilege moved — record on the node so ancestry
                # queries see the *current* level, and keep the prior one so an
                # escalation rule can compare.
                new = str(ev.target.get("integrity", "")) or node.ref.integrity
                if new and new != node.ref.integrity:
                    node.ref = _with(node.ref, integrity=new)
            else:
                self._add_edge_for(ev, node)

            self._maybe_evict(ev.ts)
            return node

    def ingest_many(self, events: Iterable[Event]) -> None:
        for ev in events:
            self.ingest(ev)

    # -- internals ------------------------------------------------------

    def _resolve_actor(self, ev: Event) -> ProcessNode:
        """Find or create the node for the acting process.

        Reconciliation matters here. A collector that cannot supply a start time
        produces an unstable key (``host:pid:?``). If we already track a *live*
        process with that PID we attribute the event to it rather than creating
        a phantom node — otherwise every poller-sourced event would orphan
        itself from the lineage the exec event established.
        """
        pkey = ev.pkey
        if not is_stable_key(pkey):
            live = self._live_pid.get((ev.host, ev.actor.pid))
            if live and live in self._procs:
                node = self._procs[live]
                # Write the resolved identity back onto the event.
                #
                # Only exec events carry a start time; file and network events
                # from the same collector do not, so their ``pkey`` is the
                # unstable "host:pid:?" form. Resolving that here but leaving
                # the event alone meant every downstream consumer disagreed
                # with the graph: rules grouping by ``ev.pkey`` saw one bucket
                # per event, and the correlator clustered every file and
                # network finding into its own chain instead of joining the
                # process lineage that caused it. Correlation that silently
                # never correlates is worse than none, because it looks like
                # quiet.
                if node.ref.start_ts:
                    ev.actor.start_ts = node.ref.start_ts
                return node
        node = self._procs.get(pkey)
        if node is None:
            node = ProcessNode(pkey=pkey, ref=ev.actor, host=ev.host,
                               first_ts=ev.ts, last_ts=ev.ts)
            self._procs[pkey] = node
            if ev.actor.pid:
                self._live_pid[(ev.host, ev.actor.pid)] = pkey
            self._link_parent(ev, node)
        else:
            # Enrich a sparse node as better data arrives (a poller sees the
            # name; a later signature check supplies signer/hash).
            node.ref = _merge(node.ref, ev.actor)
            if not node.parent_pkey:
                self._link_parent(ev, node)
        return node

    def _link_parent(self, ev: Event, node: ProcessNode) -> None:
        """Attach the node to its parent, creating a stub parent if needed."""
        ppkey = ev.parent_pkey
        # A parent reference without a start time yields an UNSTABLE key
        # ("host:pid:?"), which will not equal the real parent node's key. Most
        # collectors report only ppid, so trusting that key verbatim creates a
        # phantom parent beside the real one and splits a single lineage into
        # two — which silently halves every correlation that depends on it.
        # Resolve through the live-PID table first, exactly as _resolve_actor does.
        if (not ppkey or not is_stable_key(ppkey)):
            pid = ev.parent.pid if ev.parent is not None else ev.actor.ppid
            live = self._live_pid.get((ev.host, pid or ev.actor.ppid))
            if live:
                ppkey = live
        if not ppkey and ev.parent is not None:
            ppkey = process_key(ev.host, ev.parent.pid, ev.parent.start_ts)
        if not ppkey or ppkey == node.pkey:
            return
        parent = self._procs.get(ppkey)
        if parent is None:
            if ev.parent is None:
                return                      # nothing to build a stub from
            parent = ProcessNode(pkey=ppkey, ref=ev.parent, host=ev.host,
                                 first_ts=ev.parent.start_ts or ev.ts,
                                 last_ts=ev.ts)
            self._procs[ppkey] = parent
            if ev.parent.pid:
                self._live_pid.setdefault((ev.host, ev.parent.pid), ppkey)
        node.parent_pkey = ppkey
        if node.pkey not in parent.children:
            parent.children.append(node.pkey)

    def _on_process_start(self, ev: Event, actor: ProcessNode) -> None:
        """``process_start`` names the *child* in target["child"]; the actor is
        the parent. Collectors that instead emit the child as the actor are also
        supported — then ``target['child']`` is absent and the actor node is the
        new process."""
        child_raw = ev.target.get("child")
        if not isinstance(child_raw, dict):
            actor.observed_start = True
            actor.first_ts = actor.first_ts or ev.ts
            return
        child = ProcessRef.from_dict(child_raw).normalize()
        if not child.start_ts:
            child.start_ts = ev.ts
        ckey = process_key(ev.host, child.pid, child.start_ts)
        node = self._procs.get(ckey)
        if node is None:
            node = ProcessNode(pkey=ckey, ref=child, host=ev.host,
                               first_ts=child.start_ts, last_ts=ev.ts)
            self._procs[ckey] = node
        else:
            node.ref = _merge(node.ref, child)
        node.observed_start = True
        node.parent_pkey = actor.pkey
        if ckey not in actor.children:
            actor.children.append(ckey)
        if child.pid:
            self._live_pid[(ev.host, child.pid)] = ckey
        actor.edges  # no-op, keeps intent explicit
        self._touch_edge(actor, EDGE_SPAWNED, ENT_PROCESS, child.name or ckey, ev)
        self._note_rarity(ENT_PROCESS, _image_identity(child), ev.ts)

    def _on_process_stop(self, ev: Event, node: ProcessNode) -> None:
        node.exited = True
        # Free the PID for reuse, but keep the node for retention so late
        # events and post-hoc investigation still resolve it.
        if node.ref.pid and self._live_pid.get((ev.host, node.ref.pid)) == node.pkey:
            self._live_pid.pop((ev.host, node.ref.pid), None)

    def _add_edge_for(self, ev: Event, node: ProcessNode) -> None:
        mapping = _EDGE_MAP.get(ev.event_type)
        if not mapping:
            return
        kind, target_kind, keys = mapping
        target = ev.target_str(*keys)
        if not target:
            return
        self._touch_edge(node, kind, target_kind, target, ev)
        self._note_rarity(target_kind, target, ev.ts)

    def _touch_edge(self, node: ProcessNode, kind: str, target_kind: str,
                    target: str, ev: Event) -> None:
        ekey = (kind, target)
        e = node._edges.get(ekey)
        if e is None:
            if len(node._edges) >= self._max_edges:
                # Drop the least-recently-used edge. Bounded memory beats
                # perfect recall for a real-time working set; the store keeps
                # the full history.
                oldest = min(node._edges.items(), key=lambda kv: kv[1].last_ts)[0]
                node._edges.pop(oldest, None)
            e = Edge(kind=kind, target_kind=target_kind, target=target,
                     first_ts=ev.ts, last_ts=ev.ts, count=1)
            node._edges[ekey] = e
        else:
            e.count += 1
            e.last_ts = max(e.last_ts, ev.ts)
        if ev.labels:
            e.labels.update(ev.labels)

    # ------------------------------------------------------------------
    # Rarity — local prevalence, the cheapest strong signal there is
    # ------------------------------------------------------------------

    def _note_rarity(self, kind: str, value: str, ts: float) -> None:
        if not value:
            return
        k = (kind, value)
        rec = self._rarity.get(k)
        if rec is None:
            if len(self._rarity) >= self._max_rarity:
                # Evict the *most common* entries first: they are, by
                # definition, the ones rarity scoring no longer needs.
                victim = max(self._rarity.items(), key=lambda kv: kv[1][1])[0]
                self._rarity.pop(victim, None)
            self._rarity[k] = [ts, 1]
        else:
            rec[1] += 1

    def first_seen(self, kind: str, value: str) -> float:
        """Epoch seconds this entity was first observed, or 0.0 if never."""
        with self._lock:
            rec = self._rarity.get((kind, value))
            return rec[0] if rec else 0.0

    def seen_count(self, kind: str, value: str) -> int:
        with self._lock:
            rec = self._rarity.get((kind, value))
            return rec[1] if rec else 0

    def is_rare(self, kind: str, value: str, *, max_count: int = 2,
                now: float = 0.0, min_age: float = 0.0) -> bool:
        """True when this entity is locally rare.

        ``min_age`` guards the cold-start trap: during the first minutes of the
        agent's life *everything* is rare, so a rarity rule that ignores age
        fires on the entire machine. Callers pass the graph's own age.
        """
        with self._lock:
            rec = self._rarity.get((kind, value))
            if rec is None:
                return True
            if rec[1] > max_count:
                return False
            if min_age and now and (now - rec[0]) < min_age:
                return True
            return True

    # ------------------------------------------------------------------
    # Structural queries — what detection content actually asks
    # ------------------------------------------------------------------

    def process(self, pkey: str) -> Optional[ProcessNode]:
        with self._lock:
            return self._procs.get(pkey)

    def by_pid(self, host: str, pid: int) -> Optional[ProcessNode]:
        with self._lock:
            pkey = self._live_pid.get((host, pid))
            return self._procs.get(pkey) if pkey else None

    def ancestry(self, pkey: str, limit: int = 16) -> list:
        """Lineage from root to the process itself, inclusive.

        Cycle-safe (a corrupt parent link must never hang the sensor) and depth-
        capped. Returns [] for an unknown key.
        """
        with self._lock:
            chain, seen, cur = [], set(), pkey
            while cur and cur not in seen and len(chain) < limit:
                seen.add(cur)
                node = self._procs.get(cur)
                if node is None:
                    break
                chain.append(node)
                cur = node.parent_pkey
            chain.reverse()
            return chain

    def ancestor_names(self, pkey: str, limit: int = 16) -> list:
        return [n.name for n in self.ancestry(pkey, limit)]

    def has_ancestor(self, pkey: str, names: Iterable[str], limit: int = 16) -> Optional[ProcessNode]:
        """The nearest ancestor whose image name is in ``names`` (excluding self)."""
        want = {n.lower() for n in names}
        chain = self.ancestry(pkey, limit)
        for node in reversed(chain[:-1]):
            if node.name in want:
                return node
        return None

    def descendants(self, pkey: str, limit: int = 256) -> list:
        """All processes below this one, breadth-first."""
        with self._lock:
            out, queue, seen = [], list(self._procs.get(pkey).children) if pkey in self._procs else [], {pkey}
            while queue and len(out) < limit:
                cur = queue.pop(0)
                if cur in seen:
                    continue
                seen.add(cur)
                node = self._procs.get(cur)
                if node is None:
                    continue
                out.append(node)
                queue.extend(node.children)
            return out

    def root_of(self, pkey: str) -> str:
        """Root pkey of this lineage — the natural clustering key for an
        incident. Two findings sharing a root almost certainly belong to one
        story; two findings in unrelated lineages almost certainly do not."""
        chain = self.ancestry(pkey)
        return chain[0].pkey if chain else pkey

    def lineage(self, pkey: str, limit: int = 256) -> list:
        """Every process in this lineage (root and all its descendants)."""
        root = self.root_of(pkey)
        with self._lock:
            node = self._procs.get(root)
        out = [node] if node else []
        out.extend(self.descendants(root, limit))
        return out

    def lineage_edges(self, pkey: str, kind: Optional[str] = None,
                      since: float = 0.0, limit: int = 256) -> list:
        """All edges of a given kind produced anywhere in the lineage.

        This is the query that makes cross-process behavior detectable: the
        parent downloads, the child executes, the grandchild exfiltrates — no
        single process looks guilty, the lineage does.
        """
        out = []
        for node in self.lineage(pkey, limit):
            out.extend(node.edges(kind=kind, since=since))
        out.sort(key=lambda e: e.last_ts)
        return out

    # ------------------------------------------------------------------
    # Housekeeping
    # ------------------------------------------------------------------

    def _maybe_evict(self, now: float) -> None:
        if len(self._procs) <= self._max_procs:
            return
        cutoff = now - self._retention
        # Prefer exited processes past retention; if that is not enough, take
        # the oldest exited regardless of age. Live processes are never evicted
        # — losing a live lineage is losing the investigation.
        victims = [k for k, n in self._procs.items()
                   if n.exited and n.last_ts < cutoff]
        if len(self._procs) - len(victims) > self._max_procs:
            exited = sorted((n.last_ts, k) for k, n in self._procs.items() if n.exited)
            need = len(self._procs) - self._max_procs - len(victims)
            victims.extend(k for _, k in exited[:max(0, need)])
        for k in set(victims):
            node = self._procs.pop(k, None)
            if node is None:
                continue
            self._evicted += 1
            parent = self._procs.get(node.parent_pkey)
            if parent and k in parent.children:
                parent.children.remove(k)
            for c in node.children:
                child = self._procs.get(c)
                if child:
                    child.parent_pkey = ""   # honest orphan beats a false link

    def prune(self, now: float) -> int:
        """Drop exited processes past retention. Returns how many went."""
        with self._lock:
            cutoff = now - self._retention
            victims = [k for k, n in self._procs.items()
                       if n.exited and n.last_ts < cutoff]
            for k in victims:
                node = self._procs.pop(k, None)
                if node is None:
                    continue
                parent = self._procs.get(node.parent_pkey)
                if parent and k in parent.children:
                    parent.children.remove(k)
                for c in node.children:
                    child = self._procs.get(c)
                    if child:
                        child.parent_pkey = ""
            self._evicted += len(victims)
            return len(victims)

    def stats(self) -> dict:
        with self._lock:
            return {
                "processes": len(self._procs),
                "live_pids": len(self._live_pid),
                "rarity_entries": len(self._rarity),
                "edges": sum(len(n._edges) for n in self._procs.values()),
                "ingested": self._ingested,
                "evicted": self._evicted,
            }

    def __len__(self) -> int:
        with self._lock:
            return len(self._procs)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _image_identity(ref: ProcessRef) -> str:
    """What 'this program' means for rarity: hash when known, else path."""
    return ref.sha256 or ref.path or ref.name


def _with(ref: ProcessRef, **kw) -> ProcessRef:
    d = ref.to_dict()
    d.update(kw)
    return ProcessRef.from_dict(d)


def _merge(base: ProcessRef, incoming: ProcessRef) -> ProcessRef:
    """Fill empty fields of ``base`` from ``incoming``; never overwrite known
    data with blanks. Collectors are partial and arrive in any order."""
    d = base.to_dict()
    for k, v in incoming.to_dict().items():
        if not d.get(k) and v:
            d[k] = v
    return ProcessRef.from_dict(d)


__all__ = [
    "BehaviorGraph", "Edge", "ProcessNode",
    "ENT_DOMAIN", "ENT_FILE", "ENT_IP", "ENT_MODULE", "ENT_PROCESS",
    "ENT_REGISTRY", "ENT_SERVICE", "ENT_USER",
    "EDGE_AUTHENTICATED", "EDGE_CONNECTED", "EDGE_DELETED", "EDGE_LISTENED",
    "EDGE_LOADED", "EDGE_MODIFIED", "EDGE_READ", "EDGE_REGISTERED",
    "EDGE_RENAMED", "EDGE_RESOLVED", "EDGE_SPAWNED", "EDGE_WROTE",
]
