"""Linux eBPF process collector — the first kernel-grade sensor.

This is the tier that replaces polling. Six tracepoint programs feed one ring
buffer: process exec and exit, file open/rename/unlink, and TCP connect/listen.
Every event arrives at the moment it happens, in order, with the parent still
resolvable — the three things a ``psutil`` poller structurally cannot do.

The difference is not incremental. Running ``env true`` produces *two* execs in
one PID; a poller reports at most one of them, chosen by timing. Every
living-off-the-land chain is built out of exactly those short-lived execs.

Design notes that matter more than the plumbing:

**No bcc, no runtime LLVM, no kernel headers.** The BPF object is loaded through
``libbpf`` via ctypes. A shipped build carries a *prebuilt* ``exec.bpf.o``, so
target machines need no toolchain at all; clang is used only when building from
source, and the result is cached. CO-RE relocations make one object portable
across kernel versions.

**Losses are counted in the kernel.** The BPF program increments a drop counter
whenever a ring-buffer reservation fails, and this module reads it and reports
it as ``CollectorHealth.dropped``. The ring is the only place events can be lost,
and it is instrumented, because a sensor that loses events quietly is worse than
one that is honestly absent.

**Two clocks, deliberately.** The kernel stamps events with CLOCK_MONOTONIC,
which an attacker cannot move; userspace converts to wall-clock for display and
keeps the monotonic value in ``fields``. Timeline correctness survives a clock
change, which is a routine anti-forensics step.

**Enrichment is marked, never blended.** The kernel gives pid, ppid, uid, comm
and the exec'd path — all race-free. Command line and resolved image path come
from ``/proc``, which can lose the race with a very short-lived process; when it
does, the field is left empty and ``enrich_misses`` counts it. Reconstructed
data is never presented as observed data.

**Volume is handled in the kernel, and the reasons are kept apart.** A build
machine opens tens of thousands of files a second, so the BPF program filters
before it reserves ring space, and it distinguishes three things that all look
alike from userspace: ``filtered`` (uninteresting by policy — the filter
working), ``throttled`` (over a per-process budget — a decision, recorded), and
``dropped`` (the ring was full — a genuine failure, and the only one that counts
toward the loss ratio). A sensor that folds these together can report perfect
health while blind.

**Reads are watched, not swept.** Emitting every file read is not affordable, so
the kernel consults a coarse two-length prefix gate populated from userspace,
and precise matching happens up here where it is free. The gate deliberately
lets through more than it needs to; being coarse is what keeps it cheap enough
to sit in the open path.

**Partial attach is a supported state.** Each program attaches independently and
a failure is recorded per program rather than failing the tier: a kernel missing
``renameat2`` should cost you rename telemetry, not the whole sensor.

Known gaps, stated rather than implied: UDP is not collected here (Valkyrie's
DNS interceptor already owns that path), connects are captured at TCP_SYN_SENT
so a connection that never leaves SYN_SENT is still reported as attempted, and
relative paths are resolved against ``/proc/<pid>/cwd`` best-effort — a resolved
path is marked as such.
"""

from __future__ import annotations

import ctypes as C
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Optional

from .base import Collector, TierStatus

# --- wire format (must match struct vk_event in bpf/sensor.bpf.c) ----------
#   __u64 ts_ns; __u32 type,pid,tid,ppid,uid,gid; __s32 aux;
#   __u32 dport,sport; __u16 family,protocol; __u8 daddr[16];
#   char comm[16]; char path[256];
_EVENT_FMT = "<Q6Ii2I2H16s16s256s"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)      # 336

VK_EV_EXEC        = 1
VK_EV_EXIT        = 2
VK_EV_FILE_WRITE  = 3
VK_EV_FILE_READ   = 4
VK_EV_FILE_RENAME = 5
VK_EV_FILE_DELETE = 6
VK_EV_NET_CONNECT = 7
VK_EV_NET_LISTEN  = 8

# stats/config map indices — must match the #defines in the BPF source
_ST_DROPPED, _ST_EMITTED, _ST_THROTTLED, _ST_FILTERED = 0, 1, 2, 3
_CFG_RATE_PER_SEC, _CFG_WATCH_READS = 0, 1

AF_INET, AF_INET6 = 2, 10

_BPF_DIR = Path(__file__).resolve().parent / "bpf"
_BPF_SRC = _BPF_DIR / "sensor.bpf.c"
_BPF_OBJ = _BPF_DIR / "sensor.bpf.o"           # optional prebuilt, shipped

# Paths whose *reads* are worth an event. The kernel gate is derived from these
# (see _gate_keys); userspace matches against the full string, so the gate can
# be coarse without the detections being coarse.
DEFAULT_WATCH_READS = (
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/",
    "/root/.ssh", "/root/.aws", "/var/lib/sss/secrets",
    "/etc/krb5.keytab",
)

_TRACEFS = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
_EXEC_TP = "events/sched/sched_process_exec/id"


# ---------------------------------------------------------------------------
# libbpf binding
# ---------------------------------------------------------------------------

_RINGBUF_CB = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_void_p, C.c_size_t)
_PRINT_CB = C.CFUNCTYPE(C.c_int, C.c_int, C.c_char_p, C.c_void_p)


class _LibBpf:
    """Minimal ctypes surface over libbpf. Loaded lazily so importing this
    module on a machine without libbpf is harmless."""

    _inst: Optional["_LibBpf"] = None
    _load_error = ""

    def __init__(self) -> None:
        self.lib = C.CDLL("libbpf.so.1", use_errno=True)
        f = self.lib
        f.bpf_object__open_file.restype = C.c_void_p
        f.bpf_object__open_file.argtypes = [C.c_char_p, C.c_void_p]
        f.bpf_object__load.restype = C.c_int
        f.bpf_object__load.argtypes = [C.c_void_p]
        f.bpf_object__close.argtypes = [C.c_void_p]
        f.bpf_object__find_program_by_name.restype = C.c_void_p
        f.bpf_object__find_program_by_name.argtypes = [C.c_void_p, C.c_char_p]
        f.bpf_program__attach.restype = C.c_void_p
        f.bpf_program__attach.argtypes = [C.c_void_p]
        f.bpf_link__destroy.restype = C.c_int
        f.bpf_link__destroy.argtypes = [C.c_void_p]
        f.bpf_object__find_map_by_name.restype = C.c_void_p
        f.bpf_object__find_map_by_name.argtypes = [C.c_void_p, C.c_char_p]
        f.bpf_map__fd.restype = C.c_int
        f.bpf_map__fd.argtypes = [C.c_void_p]
        f.bpf_map__set_max_entries.restype = C.c_int
        f.bpf_map__set_max_entries.argtypes = [C.c_void_p, C.c_uint]
        f.bpf_map_lookup_elem.restype = C.c_int
        f.bpf_map_lookup_elem.argtypes = [C.c_int, C.c_void_p, C.c_void_p]
        f.bpf_map_update_elem.restype = C.c_int
        f.bpf_map_update_elem.argtypes = [C.c_int, C.c_void_p, C.c_void_p,
                                          C.c_ulonglong]
        f.bpf_object__next_program.restype = C.c_void_p
        f.bpf_object__next_program.argtypes = [C.c_void_p, C.c_void_p]
        f.bpf_program__name.restype = C.c_char_p
        f.bpf_program__name.argtypes = [C.c_void_p]
        f.ring_buffer__new.restype = C.c_void_p
        f.ring_buffer__new.argtypes = [C.c_int, _RINGBUF_CB, C.c_void_p, C.c_void_p]
        f.ring_buffer__poll.restype = C.c_int
        f.ring_buffer__poll.argtypes = [C.c_void_p, C.c_int]
        f.ring_buffer__free.argtypes = [C.c_void_p]
        f.libbpf_set_print.restype = C.c_void_p
        f.libbpf_set_print.argtypes = [_PRINT_CB]

    @classmethod
    def get(cls) -> Optional["_LibBpf"]:
        if cls._inst is None and not cls._load_error:
            try:
                cls._inst = cls()
            except OSError as exc:
                cls._load_error = str(exc)
        return cls._inst

    @classmethod
    def why_unavailable(cls) -> str:
        cls.get()
        return cls._load_error or ""


# libbpf writes diagnostics through a printf-style callback. The variadic
# arguments cannot be expanded from ctypes, so the format string is kept as-is:
# it carries the gist ("failed to determine tracepoint ... perf event ID"), and
# the actionable specifics come from preflight, which checks the same conditions
# directly and in operator language.
_libbpf_messages: list = []


def _print_cb(level: int, fmt: bytes, _va) -> int:
    if level <= 1:                                  # WARN and below
        try:
            msg = (fmt or b"").decode("utf-8", "replace").strip()
        except Exception:
            return 0
        _libbpf_messages.append(msg)
        del _libbpf_messages[:-16]
    return 0


_PRINT_HANDLE = _PRINT_CB(_print_cb)                # keep a reference alive


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def _cache_dir() -> Path:
    env = os.environ.get("VALKYRIE_BPF_CACHE")
    if env:
        return Path(env)
    try:
        from ..platform_paths import data_dir           # type: ignore
        return Path(data_dir()) / "bpf"
    except Exception:
        return Path(tempfile.gettempdir()) / "valkyrie-bpf"


def object_path() -> tuple:
    """Locate a loadable BPF object. Returns (path, source) or (None, reason).

    Order is deliberate: a *shipped prebuilt* object wins, because production
    endpoints have no compiler and should not need one. Building from source is
    the developer path and is cached so it happens once.
    """
    if _BPF_OBJ.is_file():
        return _BPF_OBJ, "prebuilt"
    cached = _cache_dir() / "sensor.bpf.o"
    if cached.is_file() and _BPF_SRC.is_file() and \
            cached.stat().st_mtime >= _BPF_SRC.stat().st_mtime:
        return cached, "cached"
    return None, "not built"


def build_object(force: bool = False) -> tuple:
    """Compile the BPF source with clang. Returns (path, "") or (None, reason)."""
    if not force:
        path, src = object_path()
        if path is not None:
            return path, ""
    if not _BPF_SRC.is_file():
        return None, f"BPF source missing at {_BPF_SRC}"
    clang = shutil.which("clang")
    if not clang:
        return None, ("clang not found — install clang, or ship a prebuilt "
                      "sensor.bpf.o next to the source")
    out_dir = _cache_dir()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return None, f"cannot create BPF cache dir {out_dir}: {exc}"
    out = out_dir / "sensor.bpf.o"

    machine = os.uname().machine
    arch = {"x86_64": "x86", "aarch64": "arm64", "armv7l": "arm",
            "ppc64le": "powerpc", "s390x": "s390"}.get(machine, machine)
    cmd = [
        clang, "-target", "bpf", f"-D__TARGET_ARCH_{arch}",
        # asm/types.h lives in the arch-specific include dir on Debian/Ubuntu.
        "-I", f"/usr/include/{machine}-linux-gnu",
        "-O2", "-g",                                # -g is required: it emits the
        "-c", str(_BPF_SRC), "-o", str(out),        # BTF that CO-RE relocates on
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"clang invocation failed: {exc}"
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()[-3:]
        return None, "clang failed: " + " | ".join(tail)
    return out, ""


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------

class EbpfCollector(Collector):
    """Real-time process, file and network collection via BPF tracepoints."""

    tier = "ebpf"

    def __init__(self, on_event: Callable, *, host: str = "",
                 ring_bytes: int = 8 << 20, poll_ms: int = 200,
                 enrich: bool = True, watch_reads: bool = True,
                 watch_paths: Optional[tuple] = None,
                 file_rate_limit: int = 500) -> None:
        super().__init__(on_event, host=host)
        self._ring_bytes = ring_bytes
        self._poll_ms = poll_ms
        self._enrich = enrich
        self._watch_reads = watch_reads
        self._watch_paths = tuple(watch_paths) if watch_paths is not None \
            else default_watch_paths()
        self._file_rate_limit = file_rate_limit
        self._obj = None
        self._links: list = []
        self._rb = None
        self._stats_fd = -1
        self._cb_handle = None            # must outlive the ring buffer
        self._boot_offset = 0.0
        self._cwd_cache: dict = {}
        # Reads the coarse kernel gate let through but the precise userspace
        # prefixes rejected. Tracked apart from the kernel's own counter
        # because health.filtered is refreshed from a map (an absolute value)
        # and incrementing the same field here would clobber it every poll.
        self._narrowed = 0

    # -- preflight ------------------------------------------------------

    @classmethod
    def preflight(cls) -> TierStatus:
        """Check every precondition separately, so the reason is actionable."""
        detail = {}
        if sys.platform != "linux":
            return TierStatus(cls.tier, False, f"not Linux ({sys.platform})")

        if os.geteuid() != 0:
            # CAP_BPF/CAP_PERFMON would also do; euid is the check that is both
            # cheap and true in the overwhelming majority of deployments.
            return TierStatus(cls.tier, False,
                              "requires root (or CAP_BPF + CAP_PERFMON)")

        if _LibBpf.get() is None:
            return TierStatus(cls.tier, False,
                              f"libbpf.so.1 not loadable: {_LibBpf.why_unavailable()}"
                              " — install libbpf (Debian/Ubuntu: libbpf1)")

        btf = Path("/sys/kernel/btf/vmlinux")
        if not btf.is_file():
            return TierStatus(cls.tier, False,
                              "kernel BTF missing at /sys/kernel/btf/vmlinux — "
                              "CO-RE needs a CONFIG_DEBUG_INFO_BTF kernel")
        detail["btf"] = str(btf)

        tracefs = next((p for p in _TRACEFS if (Path(p) / _EXEC_TP).is_file()), "")
        if not tracefs:
            return TierStatus(cls.tier, False,
                              "tracefs not mounted — run: "
                              "mount -t tracefs nodev /sys/kernel/tracing")
        detail["tracefs"] = tracefs

        # Report which optional tracepoints exist. A missing one costs that
        # signal, not the tier, so this is detail rather than a rejection.
        optional = {
            "file": "events/syscalls/sys_enter_openat/id",
            "rename": "events/syscalls/sys_enter_renameat2/id",
            "unlink": "events/syscalls/sys_enter_unlinkat/id",
            "network": "events/sock/inet_sock_set_state/id",
        }
        missing = [name for name, rel in optional.items()
                   if not (Path(tracefs) / rel).is_file()]
        detail["signals"] = ",".join(sorted(set(optional) - set(missing))) or "process only"
        if missing:
            detail["unavailable_signals"] = ",".join(missing)

        path, source = object_path()
        if path is None:
            if not shutil.which("clang"):
                return TierStatus(cls.tier, False,
                                  "no prebuilt sensor.bpf.o and clang not found")
            detail["object"] = "will build from source"
        else:
            detail["object"] = f"{path} ({source})"
        detail["kernel"] = os.uname().release
        return TierStatus(cls.tier, True, "", detail)

    # -- lifecycle ------------------------------------------------------

    def _run(self) -> None:
        lib = _LibBpf.get()
        if lib is None:
            self.health.last_error = "libbpf unavailable"
            return
        lib.lib.libbpf_set_print(_PRINT_HANDLE)

        path, err = build_object()
        if path is None:
            self.health.last_error = err
            return

        obj = lib.lib.bpf_object__open_file(str(path).encode(), None)
        if not obj:
            self.health.last_error = f"bpf_object__open_file failed: {_last_msg()}"
            return
        self._obj = obj

        # Size the ring before load; after load the map is fixed.
        ring_map = lib.lib.bpf_object__find_map_by_name(obj, b"vk_events")
        if ring_map:
            lib.lib.bpf_map__set_max_entries(ring_map, _round_pow2(self._ring_bytes))

        if lib.lib.bpf_object__load(obj) != 0:
            self.health.last_error = (f"BPF verifier/load failed "
                                      f"(errno {C.get_errno()}): {_last_msg()}")
            return

        self._configure(lib, obj)

        # Attach every program independently. A kernel without renameat2 should
        # cost rename telemetry, not the whole sensor, so a failure here is
        # recorded against that program and the rest continue.
        attached, unattached = [], []
        prog = lib.lib.bpf_object__next_program(obj, None)
        while prog:
            name = (lib.lib.bpf_program__name(prog) or b"").decode()
            link = lib.lib.bpf_program__attach(prog)
            if link:
                self._links.append(link)
                attached.append(name)
            else:
                unattached.append((name, _last_msg()))
            prog = lib.lib.bpf_object__next_program(obj, prog)
        self.health.attached = tuple(attached)
        self.health.unattached = tuple(unattached)
        if not attached:
            self.health.last_error = "no BPF program could be attached"
            return

        stats_map = lib.lib.bpf_object__find_map_by_name(obj, b"vk_stats")
        self._stats_fd = lib.lib.bpf_map__fd(stats_map) if stats_map else -1

        ring_fd = lib.lib.bpf_map__fd(ring_map) if ring_map else -1
        if ring_fd < 0:
            self.health.last_error = "ring buffer map not found"
            return

        # The callback must stay referenced for the ring buffer's whole life:
        # if Python collects it, the kernel calls into freed memory.
        self._cb_handle = _RINGBUF_CB(self._on_sample)
        self._rb = lib.lib.ring_buffer__new(ring_fd, self._cb_handle, None, None)
        if not self._rb:
            self.health.last_error = f"ring_buffer__new failed: {_last_msg()}"
            return

        # CLOCK_MONOTONIC → epoch. Computed once; the monotonic value is kept on
        # every event so a wall-clock change cannot corrupt ordering.
        self._boot_offset = time.time() - time.clock_gettime(time.CLOCK_MONOTONIC)

        while not self._stop.is_set():
            rc = lib.lib.ring_buffer__poll(self._rb, self._poll_ms)
            if rc < 0 and rc != -4:                   # -EINTR is routine
                self.health.last_error = f"ring_buffer__poll returned {rc}"
                break
            self._refresh_stats()

    def _configure(self, lib, obj) -> None:
        """Push runtime policy into the BPF maps.

        Keeping the rate limit and the read-gate in maps rather than in the
        compiled program means an operator can retune a noisy endpoint without
        a rebuild — and, more importantly, means the shipped prebuilt object is
        the same bytes everywhere, which is what makes it auditable.
        """
        cfg = lib.lib.bpf_object__find_map_by_name(obj, b"vk_config")
        if cfg:
            fd = lib.lib.bpf_map__fd(cfg)
            for idx, value in ((_CFG_RATE_PER_SEC, self._file_rate_limit),
                               (_CFG_WATCH_READS, 1 if self._watch_reads else 0)):
                k, v = C.c_uint(idx), C.c_ulonglong(int(value))
                lib.lib.bpf_map_update_elem(fd, C.byref(k), C.byref(v), 0)

        if not self._watch_reads:
            return
        gates = {8: lib.lib.bpf_object__find_map_by_name(obj, b"vk_gate8"),
                 16: lib.lib.bpf_object__find_map_by_name(obj, b"vk_gate16")}
        one = C.c_ubyte(1)
        for width, key in gate_keys(self._watch_paths):
            m = gates.get(width)
            if not m:
                continue
            buf = C.create_string_buffer(key, width)
            lib.lib.bpf_map_update_elem(lib.lib.bpf_map__fd(m), buf,
                                        C.byref(one), 0)

    def _shutdown(self) -> None:
        lib = _LibBpf.get()
        if lib is None:
            return
        self._refresh_stats()
        if self._rb:
            lib.lib.ring_buffer__free(self._rb)
            self._rb = None
        for link in self._links:
            lib.lib.bpf_link__destroy(link)
        self._links = []
        if self._obj:
            lib.lib.bpf_object__close(self._obj)
            self._obj = None
        self._cb_handle = None

    # -- data path ------------------------------------------------------

    def _on_sample(self, _ctx, data, size) -> int:
        try:
            if size < _EVENT_SIZE:
                self.health.decode_errors += 1
                return 0
            ev = self._decode(C.string_at(data, _EVENT_SIZE))
            if ev is not None:
                self._emit(ev)
        except Exception as exc:                      # never unwind into C
            self.health.decode_errors += 1
            self.health.last_error = f"decode: {type(exc).__name__}: {exc}"
        return 0

    def _decode(self, payload: bytes):
        from ..nyx.schema import (
            CONF_OBSERVED, EV_FILE_DELETE, EV_FILE_READ, EV_FILE_RENAME,
            EV_FILE_WRITE, EV_NET_CONNECT, EV_NET_LISTEN, EV_PROCESS_START,
            EV_PROCESS_STOP, Event, ProcessRef, cmdline_features,
        )
        (ts_ns, etype, pid, tid, ppid, uid, gid, aux, dport, sport,
         family, protocol, addr_raw, comm_raw, path_raw) = struct.unpack(
            _EVENT_FMT, payload)

        comm = _cstr(comm_raw)
        raw_path = _cstr(path_raw)
        ts = self._boot_offset + ts_ns / 1e9
        base_fields = {"ts_monotonic_ns": ts_ns, "tid": tid, "uid": uid}

        def actor(**kw) -> ProcessRef:
            return ProcessRef(pid=pid, ppid=ppid, name=comm, user=str(uid), **kw)

        # --- process lifecycle ---------------------------------------
        if etype == VK_EV_EXEC:
            cmdline, exe = ("", "")
            if self._enrich:
                cmdline, exe = self._enrich_from_proc(pid)
            ref = actor(path=exe or raw_path, start_ts=ts, cmdline=cmdline)
            ref.features = cmdline_features(cmdline)
            # Supply a parent reference ONLY when it carries information. The
            # graph resolves a known parent through its live-PID table from
            # actor.ppid alone; a nameless stub would manufacture an anonymous
            # root that shows up in every lineage as an empty string.
            parent = None
            if ppid:
                pname = _proc_comm(ppid)
                if pname:
                    parent = ProcessRef(pid=ppid, name=pname)
            return Event(
                event_type=EV_PROCESS_START, ts=ts, host=self.host,
                user=str(uid), actor=ref, parent=parent, source="ebpf",
                confidence=CONF_OBSERVED,
                fields={**base_fields, "gid": gid,
                        "kernel_fields": ["pid", "ppid", "uid", "gid", "comm",
                                          "filename"],
                        "procfs_fields": [f for f, v in (("cmdline", cmdline),
                                                         ("exe", exe)) if v],
                        "exec_path": raw_path})

        if etype == VK_EV_EXIT:
            self._cwd_cache.pop(pid, None)
            return Event(event_type=EV_PROCESS_STOP, ts=ts, host=self.host,
                         user=str(uid), actor=actor(), source="ebpf",
                         confidence=CONF_OBSERVED,
                         target={"exit_code": aux}, fields=base_fields)

        # --- file activity --------------------------------------------
        file_types = {
            VK_EV_FILE_WRITE:  EV_FILE_WRITE,
            VK_EV_FILE_READ:   EV_FILE_READ,
            VK_EV_FILE_RENAME: EV_FILE_RENAME,
            VK_EV_FILE_DELETE: EV_FILE_DELETE,
        }
        if etype in file_types:
            path, resolved = self._resolve_path(pid, raw_path)
            # The kernel gate is coarse on purpose; the precise decision about
            # which reads are worth reporting is made here, where a full string
            # comparison is free.
            if etype == VK_EV_FILE_READ and not self._is_watched(path):
                self._narrowed += 1
                return None
            return Event(
                event_type=file_types[etype], ts=ts, host=self.host,
                user=str(uid), actor=actor(), target={"path": path},
                source="ebpf", confidence=CONF_OBSERVED,
                fields={**base_fields, "open_flags": aux, "raw_path": raw_path,
                        "path_resolved_from_cwd": resolved})

        # --- network ---------------------------------------------------
        if etype in (VK_EV_NET_CONNECT, VK_EV_NET_LISTEN):
            ip = _format_addr(addr_raw, family)
            return Event(
                event_type=(EV_NET_CONNECT if etype == VK_EV_NET_CONNECT
                            else EV_NET_LISTEN),
                ts=ts, host=self.host, user=str(uid), actor=actor(),
                target={"ip": ip, "port": dport, "proto": "tcp",
                        "src_port": sport},
                source="ebpf", confidence=CONF_OBSERVED,
                fields={**base_fields, "family": family, "protocol": protocol})

        self.health.decode_errors += 1
        return None

    # -- enrichment -----------------------------------------------------

    def _enrich_from_proc(self, pid: int) -> tuple:
        """Best-effort command line and resolved image path.

        Races a very short-lived process by design: the kernel event is already
        complete and delivered, this only adds detail. A miss leaves the fields
        empty and increments ``enrich_misses`` — it never blocks, retries, or
        guesses.
        """
        cmdline, exe = "", ""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmdline = fh.read(4096).replace(b"\x00", b" ").strip().decode(
                    "utf-8", "replace")
        except OSError:
            self.health.enrich_misses += 1
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            pass
        return cmdline, exe

    def _resolve_path(self, pid: int, raw: str) -> tuple:
        """Make a syscall path absolute. Returns (path, was_resolved).

        openat takes a path relative to a directory fd, so what the kernel hands
        us is whatever the caller passed. Resolving against ``/proc/<pid>/cwd``
        covers the AT_FDCWD case, which is the overwhelming majority; a path
        relative to some other fd is left as-is rather than guessed, and the
        flag says which happened so a rule never mistakes one for the other.
        """
        if not raw or raw.startswith("/"):
            return raw, False
        cwd = self._cwd_cache.get(pid)
        if cwd is None:
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                cwd = ""
            if len(self._cwd_cache) > 4096:
                self._cwd_cache.clear()
            self._cwd_cache[pid] = cwd
        if not cwd:
            return raw, False
        return os.path.normpath(os.path.join(cwd, raw)), True

    def _is_watched(self, path: str) -> bool:
        return any(path.startswith(prefix) for prefix in self._watch_paths)

    def _refresh_stats(self) -> None:
        """Read the kernel-side counters. This is where loss becomes visible."""
        if self._stats_fd < 0:
            return
        lib = _LibBpf.get()
        if lib is None:
            return
        counters = {}
        for idx, attr in ((_ST_DROPPED, "dropped"),
                          (_ST_THROTTLED, "throttled"),
                          (_ST_FILTERED, "filtered")):
            key = C.c_uint(idx)
            val = C.c_ulonglong(0)
            if lib.lib.bpf_map_lookup_elem(self._stats_fd, C.byref(key),
                                           C.byref(val)) == 0:
                counters[attr] = int(val.value)
        self.health.dropped = counters.get("dropped", self.health.dropped)
        self.health.throttled = counters.get("throttled", self.health.throttled)
        # Everything the sensor deliberately did not ship: the kernel gate's
        # rejections plus userspace's narrowing of what the gate let through.
        self.health.filtered = counters.get("filtered", 0) + self._narrowed


# Kept so existing callers and docs that name the process-only collector still
# work; the class now covers file and network signals too.
EbpfProcessCollector = EbpfCollector


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _proc_comm(pid: int) -> str:
    """Image name of a running process, or "" if it has already gone."""
    try:
        with open(f"/proc/{pid}/comm", "rb") as fh:
            return fh.read(64).strip().decode("utf-8", "replace")
    except OSError:
        return ""


def default_watch_paths() -> tuple:
    """Sensitive read paths: the built-in list plus per-user credential stores.

    Home-directory paths cannot be hardcoded, so they are enumerated at startup
    from the password database. This is what makes ``~/.ssh/id_rsa`` and
    ``~/.aws/credentials`` observable at all — the single most valuable read
    telemetry on a developer or operator workstation.
    """
    paths = list(DEFAULT_WATCH_READS)
    try:
        import pwd
        for entry in pwd.getpwall():
            home = entry.pw_dir
            if not home or home in ("/", "/nonexistent", "/dev/null"):
                continue
            paths += [f"{home}/.ssh", f"{home}/.aws", f"{home}/.kube",
                      f"{home}/.docker/config.json", f"{home}/.gnupg",
                      f"{home}/.config/gcloud"]
    except Exception:
        pass
    # De-duplicate while keeping order stable, so the gate map is deterministic.
    seen, out = set(), []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return tuple(out)


def gate_keys(prefixes) -> list:
    """Derive coarse kernel gate keys from precise userspace prefixes.

    The kernel can afford one or two fixed-width hash lookups per read, not a
    string search, so each prefix becomes a fixed-width key:

        <= 8 chars   an 8-byte key   (matches everything beneath it)
        >= 16 chars  a 16-byte key   (its first 16 bytes)
        9..15 chars  an 8-byte key   — deliberately BROADER than the prefix

    The last case is the interesting one: an exact 9-to-15-byte gate is
    impossible with fixed widths, so the gate lets through more than the rule
    wants and userspace narrows it. Being coarse in the kernel and precise in
    userspace is the whole design; a gate that tried to be exact would need
    unbounded work in the open path.
    """
    out = []
    for prefix in prefixes:
        raw = prefix.encode("utf-8", "replace")
        if len(raw) >= 16:
            out.append((16, raw[:16]))
        else:
            out.append((8, raw[:8].ljust(8, b"\x00")))
    # Stable, de-duplicated.
    return sorted(set(out))


def _format_addr(raw: bytes, family: int) -> str:
    """Render a kernel address blob as text. Never raises on garbage."""
    import socket
    try:
        if family == AF_INET6:
            return socket.inet_ntop(socket.AF_INET6, raw[:16])
        return socket.inet_ntop(socket.AF_INET, raw[:4])
    except (OSError, ValueError):
        return ""


def _cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _last_msg() -> str:
    return _libbpf_messages[-1] if _libbpf_messages else "no libbpf diagnostic"


def _round_pow2(n: int) -> int:
    """Ring-buffer size must be a power of two and page-multiple."""
    page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    n = max(n, page)
    p = 1
    while p < n:
        p <<= 1
    return p


__all__ = ["EbpfCollector", "EbpfProcessCollector", "build_object",
           "default_watch_paths", "gate_keys", "object_path"]
