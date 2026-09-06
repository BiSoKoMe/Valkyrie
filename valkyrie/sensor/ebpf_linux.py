"""Linux eBPF process collector — the first kernel-grade sensor.

This is the tier that replaces polling. It attaches to the ``sched_process_exec``
and ``sched_process_exit`` tracepoints and delivers every exec at the moment it
happens, in order, with the parent still resolvable — the three things a
``psutil`` poller structurally cannot do.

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

# --- wire format (must match struct vk_event in bpf/exec.bpf.c) ------------
#   __u64 ts_ns; __u32 type,pid,tid,ppid,uid,gid; __s32 exit_code;
#   char comm[16]; char filename[256];
_EVENT_FMT = "<Q6Ii16s256s"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)      # 308; C pads the struct to 312

VK_EV_EXEC = 1
VK_EV_EXIT = 2

_BPF_DIR = Path(__file__).resolve().parent / "bpf"
_BPF_SRC = _BPF_DIR / "exec.bpf.c"
_BPF_OBJ = _BPF_DIR / "exec.bpf.o"             # optional prebuilt, shipped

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
    cached = _cache_dir() / "exec.bpf.o"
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
                      "exec.bpf.o next to the source")
    out_dir = _cache_dir()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return None, f"cannot create BPF cache dir {out_dir}: {exc}"
    out = out_dir / "exec.bpf.o"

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

class EbpfProcessCollector(Collector):
    """Real-time process exec/exit collection via BPF tracepoints."""

    tier = "ebpf"

    def __init__(self, on_event: Callable, *, host: str = "",
                 ring_bytes: int = 4 << 20, poll_ms: int = 200,
                 enrich: bool = True) -> None:
        super().__init__(on_event, host=host)
        self._ring_bytes = ring_bytes
        self._poll_ms = poll_ms
        self._enrich = enrich
        self._obj = None
        self._links: list = []
        self._rb = None
        self._stats_fd = -1
        self._cb_handle = None            # must outlive the ring buffer
        self._boot_offset = 0.0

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

        path, source = object_path()
        if path is None:
            if not shutil.which("clang"):
                return TierStatus(cls.tier, False,
                                  "no prebuilt exec.bpf.o and clang not found")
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

        for prog_name in (b"vk_handle_exec", b"vk_handle_exit"):
            prog = lib.lib.bpf_object__find_program_by_name(obj, prog_name)
            if not prog:
                self.health.last_error = f"program {prog_name.decode()} not in object"
                return
            link = lib.lib.bpf_program__attach(prog)
            if not link:
                self.health.last_error = (f"attach {prog_name.decode()} failed: "
                                          f"{_last_msg()}")
                return
            self._links.append(link)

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
            self._refresh_drops()

    def _shutdown(self) -> None:
        lib = _LibBpf.get()
        if lib is None:
            return
        self._refresh_drops()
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
            CONF_OBSERVED, EV_PROCESS_START, EV_PROCESS_STOP, Event, ProcessRef,
            cmdline_features,
        )
        (ts_ns, etype, pid, tid, ppid, uid, gid, exit_code,
         comm_raw, file_raw) = struct.unpack(_EVENT_FMT, payload)

        comm = _cstr(comm_raw)
        path = _cstr(file_raw)
        ts = self._boot_offset + ts_ns / 1e9

        if etype == VK_EV_EXIT:
            ref = ProcessRef(pid=pid, ppid=ppid, name=comm, user=str(uid))
            return Event(event_type=EV_PROCESS_STOP, ts=ts, host=self.host,
                         user=str(uid), actor=ref, source="ebpf",
                         confidence=CONF_OBSERVED,
                         target={"exit_code": exit_code},
                         fields={"ts_monotonic_ns": ts_ns, "tid": tid})

        if etype != VK_EV_EXEC:
            self.health.decode_errors += 1
            return None

        cmdline, exe = "", ""
        if self._enrich:
            cmdline, exe = self._enrich_from_proc(pid)

        ref = ProcessRef(pid=pid, ppid=ppid, name=comm, path=exe or path,
                         user=str(uid), start_ts=ts, cmdline=cmdline)
        ref.features = cmdline_features(cmdline)

        # Supply a parent reference ONLY when it carries information. The graph
        # resolves a known parent through its live-PID table from actor.ppid
        # alone; handing it a nameless stub instead manufactures an anonymous
        # root that shows up in every lineage as an empty string. For parents
        # that started before this collector did, /proc/<ppid>/comm is the only
        # way to name them at all, so it is worth the one cheap read.
        parent = None
        if ppid:
            pname = _proc_comm(ppid)
            if pname:
                parent = ProcessRef(pid=ppid, name=pname)
        return Event(
            event_type=EV_PROCESS_START, ts=ts, host=self.host, user=str(uid),
            actor=ref, parent=parent, source="ebpf", confidence=CONF_OBSERVED,
            fields={
                "ts_monotonic_ns": ts_ns, "tid": tid, "uid": uid, "gid": gid,
                # Which fields came from the kernel and which from /proc. An
                # analyst must be able to tell observed data from reconstructed.
                "kernel_fields": ["pid", "ppid", "uid", "gid", "comm", "filename"],
                "procfs_fields": [f for f, v in (("cmdline", cmdline), ("exe", exe)) if v],
                "exec_path": path,
            })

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

    def _refresh_drops(self) -> None:
        """Read the kernel-side drop counter. This is the loss number."""
        if self._stats_fd < 0:
            return
        lib = _LibBpf.get()
        if lib is None:
            return
        key = C.c_uint(0)
        val = C.c_ulonglong(0)
        if lib.lib.bpf_map_lookup_elem(self._stats_fd, C.byref(key),
                                       C.byref(val)) == 0:
            self.health.dropped = int(val.value)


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


__all__ = ["EbpfProcessCollector", "build_object", "object_path"]
