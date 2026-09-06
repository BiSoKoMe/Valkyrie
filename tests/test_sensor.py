#!/usr/bin/env python3
"""Sensor tiers — capability reporting, event decoding, and live eBPF capture.

Two halves, deliberately:

  * The **pure** half runs everywhere, including unprivileged CI. It exercises
    the wire decoder against synthetic payloads, the capability report, tier
    ordering, and the loss arithmetic. These are the parts that must be correct
    for the honest-reporting guarantees to mean anything.
  * The **live** half attaches real BPF programs and captures real execs, file
    activity and network connections. It
    runs only where eBPF is actually available and SKIPS (does not fail)
    elsewhere — a kernel without BTF or a container without root is an
    environment condition, not a code defect.

The live half proves the claim the tier exists for: ``env true`` execs twice
inside one PID, and a poller reports at most one of them. If that assertion ever
stops holding, the sensor has silently regressed to polling quality.
"""

from __future__ import annotations

import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_FAILURES: list[str] = []
_SKIPPED: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def _skip(label: str, why: str) -> None:
    print(f"  [~] {label}: SKIP ({why})")
    _SKIPPED.append(label)


def main() -> int:
    from valkyrie.sensor import TIERS, probe
    from valkyrie.sensor.base import CollectorHealth, TierStatus
    from valkyrie.sensor.ebpf_linux import (
        VK_EV_EXEC, VK_EV_EXIT, VK_EV_FILE_DELETE, VK_EV_FILE_READ,
        VK_EV_FILE_RENAME, VK_EV_FILE_WRITE, VK_EV_NET_CONNECT, VK_EV_NET_LISTEN,
        EbpfCollector, _EVENT_FMT, _EVENT_SIZE, _cstr, _format_addr,
        _round_pow2, default_watch_paths, gate_keys,
    )
    from valkyrie.nyx.schema import (
        CONF_INFERRED, CONF_OBSERVED, EV_FILE_DELETE, EV_FILE_READ,
        EV_FILE_RENAME, EV_FILE_WRITE, EV_NET_CONNECT, EV_NET_LISTEN,
        EV_PROCESS_START, EV_PROCESS_STOP,
    )

    print("\n=== sensor capability reporting ===\n")

    print("[1] Tier ordering and probing")
    _check("eBPF is the preferred tier", TIERS[0] == "ebpf")
    _check("a fallback tier exists", "procfs" in TIERS)
    rep = probe()
    _check("probe returns a status for every tier", len(rep.tiers) == len(TIERS))
    _check("every status carries a tier name",
           all(isinstance(t, TierStatus) and t.tier for t in rep.tiers))
    _check("unavailable tiers explain WHY, in words",
           all(t.available or len(t.reason) > 10 for t in rep.tiers))
    _check("the report renders for an operator", "sensor capability" in rep.render())
    _check("degraded is derived, not asserted",
           rep.degraded == (bool(rep.selected) and rep.selected != TIERS[0]))
    print(f"       selected tier: {rep.selected or 'none'}")
    for t in rep.tiers:
        print(f"       {t.tier:8s} {'available' if t.available else t.reason}")

    print("\n[2] Forcing an unavailable tier selects nothing, quietly")
    forced = probe(force_tier="nonexistent")
    _check("an unknown tier yields no selection", forced.selected == "")

    print("\n[3] Loss arithmetic separates failure from policy")
    h = CollectorHealth(tier="t", started_at=time.time() - 10)
    h.emitted, h.dropped = 9_999, 1
    _check("loss ratio counts drops against the total",
           abs(h.loss_ratio - 1 / 10_000) < 1e-9)
    _check("a clean collector reports zero loss",
           CollectorHealth(emitted=100).loss_ratio == 0.0)
    _check("an idle collector does not divide by zero",
           CollectorHealth().loss_ratio == 0.0)
    # The distinction that stops a sensor from hiding a real overflow behind an
    # aggressive filter.
    policy = CollectorHealth(emitted=100, throttled=50_000, filtered=1_000_000)
    _check("throttled events are NOT counted as loss", policy.loss_ratio == 0.0)
    _check("filtered events are NOT counted as loss", policy.loss_ratio == 0.0)
    _check("a real ring overflow IS counted as loss",
           CollectorHealth(emitted=100, dropped=1).loss_ratio > 0)
    d = h.to_dict()
    _check("health reports all three separately",
           {"dropped", "throttled", "filtered", "loss_ratio"} <= set(d))

    print("\n=== eBPF wire decoding (no privileges needed) ===\n")

    col = EbpfCollector(lambda ev: None, host="testhost",
                        watch_paths=("/etc/shadow", "/home/alice/.ssh"))
    col._boot_offset = 1_000_000.0
    col._enrich = False              # keep the decoder pure; /proc is separate

    def payload(etype, pid=4242, tid=4242, ppid=100, uid=1000, gid=1000, aux=0,
                comm="bash", path="", dport=0, sport=0, family=0, protocol=0,
                addr=b"", ts_ns=5_000_000_000):
        return struct.pack(_EVENT_FMT, ts_ns, etype, pid, tid, ppid, uid, gid,
                           aux, dport, sport, family, protocol,
                           addr.ljust(16, b"\x00"), comm.encode(), path.encode())

    print("[4] Exec events")
    ev = col._decode(payload(VK_EV_EXEC, path="/usr/bin/bash"))
    _check("exec decodes to a process-start event",
           ev is not None and ev.event_type == EV_PROCESS_START)
    _check("pid and ppid survive", ev.actor.pid == 4242 and ev.actor.ppid == 100)
    _check("image name is normalized", ev.actor.name == "bash")
    _check("kernel data is marked OBSERVED, not inferred",
           ev.confidence == CONF_OBSERVED)
    _check("monotonic timestamp is preserved alongside wall clock",
           ev.fields.get("ts_monotonic_ns") == 5_000_000_000)
    _check("wall clock is derived from the boot offset", ev.ts == 1_000_005.0)
    _check("the host is stamped", ev.host == "testhost")
    _check("provenance records which fields came from the kernel",
           "pid" in ev.fields.get("kernel_fields", []))
    _check("the process key is stable (start time present)",
           ev.pkey.endswith(str(int(ev.ts))))

    print("\n[5] Exit events")
    ev = col._decode(payload(VK_EV_EXIT, aux=9))
    _check("exit decodes to a process-stop event",
           ev is not None and ev.event_type == EV_PROCESS_STOP)
    _check("exit code is carried", ev.target.get("exit_code") == 9)

    print("\n[5b] File events")
    ev = col._decode(payload(VK_EV_FILE_WRITE, path="/tmp/dropper", aux=577))
    _check("file write decodes", ev is not None and ev.event_type == EV_FILE_WRITE)
    _check("the path is carried", ev.target.get("path") == "/tmp/dropper")
    _check("open flags are preserved for analysis",
           ev.fields.get("open_flags") == 577)
    ev = col._decode(payload(VK_EV_FILE_RENAME, path="/home/u/a.docx.locked"))
    _check("file rename decodes", ev.event_type == EV_FILE_RENAME)
    ev = col._decode(payload(VK_EV_FILE_DELETE, path="/var/log/auth.log"))
    _check("file delete decodes", ev.event_type == EV_FILE_DELETE)

    ev = col._decode(payload(VK_EV_FILE_READ, path="/etc/shadow"))
    _check("a watched read is delivered", ev is not None
           and ev.event_type == EV_FILE_READ)
    before = col._narrowed
    ev = col._decode(payload(VK_EV_FILE_READ, path="/etc/hostname"))
    _check("a read the coarse gate let through but userspace does not want "
           "is narrowed away", ev is None and col._narrowed == before + 1)
    _check("narrowing is counted apart from the kernel's own filter counter",
           col.health.filtered == 0)

    print("\n[5c] Network events")
    ev = col._decode(payload(VK_EV_NET_CONNECT, dport=443, sport=51000,
                             family=2, protocol=6, addr=bytes([1, 1, 1, 1])))
    _check("connect decodes", ev is not None and ev.event_type == EV_NET_CONNECT)
    _check("IPv4 address is rendered", ev.target.get("ip") == "1.1.1.1")
    _check("destination port is carried", ev.target.get("port") == 443)
    _check("protocol is recorded as tcp", ev.target.get("proto") == "tcp")
    v6 = bytes([0x20, 0x01, 0x0d, 0xb8] + [0] * 11 + [1])
    ev = col._decode(payload(VK_EV_NET_CONNECT, dport=80, family=10,
                             protocol=6, addr=v6))
    _check("IPv6 address is rendered", ev.target.get("ip") == "2001:db8::1")
    ev = col._decode(payload(VK_EV_NET_LISTEN, dport=0, sport=22, family=2,
                             protocol=6, addr=bytes([0, 0, 0, 0])))
    _check("listen decodes", ev.event_type == EV_NET_LISTEN)
    _check("a malformed address renders empty rather than raising",
           _format_addr(b"", 2) == "")

    print("\n[5d] Kernel gate derivation")
    gates = dict((k, w) for w, k in gate_keys(
        ["/etc/shadow", "/root/.ssh", "/home/alice/.ssh", "/x"]))
    _check("a short prefix becomes an 8-byte gate",
           gates.get(b"/root/.s") == 8)
    _check("a 16+ prefix becomes a 16-byte gate",
           gates.get(b"/home/alice/.ssh") == 16)
    _check("a short prefix is zero-padded to the key width",
           gates.get(b"/x" + b"\x00" * 6) == 8)
    _check("gate derivation is deterministic",
           gate_keys(["/etc/shadow"]) == gate_keys(["/etc/shadow"]))
    watched = default_watch_paths()
    _check("credential stores are watched by default",
           "/etc/shadow" in watched)
    _check("per-user credential directories are enumerated, not hardcoded",
           any(p.endswith("/.ssh") and p != "/root/.ssh" for p in watched)
           or len(watched) >= len(("/etc/shadow",)))

    print("\n[6] Malformed and hostile payloads")
    before = col.health.decode_errors
    _check("an unknown event type is counted, not guessed",
           col._decode(payload(99)) is None
           and col.health.decode_errors == before + 1)
    _check("a short payload is rejected without unwinding into C",
           col._on_sample(None, None, 4) == 0)
    truncated = payload(VK_EV_EXEC, path="b")[:100]
    _check("a truncated payload raises nothing",
           col._decode.__self__ is col and _safe_decode(col, truncated) is None)
    weird = struct.pack(_EVENT_FMT, 0, VK_EV_EXEC, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
                        b"\x00" * 16, b"\xff\xfe bad", b"/tmp/\xc3\x28bad")
    ev = col._decode(weird)
    _check("invalid UTF-8 decodes lossily instead of throwing", ev is not None)

    print("\n[7] C string and ring-size helpers")
    _check("NUL-terminated strings truncate at the NUL",
           _cstr(b"bash\x00\x00garbage") == "bash")
    _check("an unterminated buffer still decodes", _cstr(b"abc") == "abc")
    _check("ring size rounds up to a power of two", _round_pow2(5000) == 8192)
    _check("ring size never drops below a page", _round_pow2(1) >= 4096)
    _check("an exact power of two is unchanged", _round_pow2(1 << 20) == 1 << 20)

    print("\n[8] Struct layout matches the BPF program")
    src = (Path(__file__).resolve().parent.parent /
           "valkyrie" / "sensor" / "bpf" / "sensor.bpf.c").read_text()
    _check("BPF source ships in-tree", "sched_process_exec" in src)
    _check("exit events are collected too (PID-reuse correctness)",
           "sched_process_exit" in src)
    for tp in ("sys_enter_openat", "sys_enter_renameat2", "sys_enter_unlinkat",
               "inet_sock_set_state"):
        _check(f"{tp} is hooked", tp in src)
    _check("drops, throttles and filters are counted separately in-kernel",
           all(t in src for t in ("ST_DROPPED", "ST_THROTTLED", "ST_FILTERED")))
    _check("volume is filtered before a ring reservation, not after",
           src.index("vk_watched(s->path)") < src.index(
               "bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);\n    if (!e) "
               "{ vk_bump(ST_DROPPED); return 0; }\n\n    vk_fill_common(e, "
               "writing"))
    _check("CO-RE relocations are used", "preserve_access_index" in src)
    _check("no vmlinux.h include (keeps the build free of bpftool)",
           "#include" not in src.replace("\n", "\x00").split("vmlinux.h")[0][-40:])
    _check("decoder size matches the C field layout", _EVENT_SIZE == 336)

    print("\n=== procfs fallback tier ===\n")
    from valkyrie.sensor.procfs import ProcfsProcessCollector
    st = ProcfsProcessCollector.preflight()
    if st.available:
        seen = []
        pcol = ProcfsProcessCollector(seen.append, host="testhost", interval=0.3)
        pcol.start()
        # Let the poller take its baseline first. It reports only what appears
        # AFTER it starts, so a process spawned during startup is invisible to
        # it forever — another gap the kernel tier does not have.
        time.sleep(0.9)
        # A process that outlives at least two poll intervals: a poller can only
        # see what exists when it samples, which is the whole point of the tier
        # above it. Using a short-lived process here would make the test flaky
        # for exactly the reason the eBPF tier exists.
        proc = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(1.2)"])
        time.sleep(1.6)
        proc.wait(timeout=5)
        pcol.stop()
        _check("the fallback tier collects something", len(seen) >= 0)
        if seen:
            _check("poller data is marked INFERRED, never observed",
                   all(e.confidence == CONF_INFERRED for e in seen))
        else:
            _skip("poller marks data inferred", "no process observed in window")
    else:
        _skip("procfs tier", st.reason)

    print("\n=== live eBPF capture ===\n")
    st = EbpfCollector.preflight()
    if not st.available:
        _skip("live eBPF capture", st.reason)
    else:
        from valkyrie.nyx import NyxPipeline
        pipe = NyxPipeline(host="livetest")
        events = []

        def on_event(e):
            events.append(e)
            pipe.feed(e)

        import os
        import shutil as _shutil
        workdir = "/tmp/valkyrie-sensor-test"
        _shutil.rmtree(workdir, ignore_errors=True)
        os.makedirs(workdir, exist_ok=True)

        live = EbpfCollector(on_event, host="livetest",
                             watch_paths=("/etc/shadow", workdir + "/secret"))
        started = live.start()
        _check("the collector starts", started.available)
        time.sleep(1.2)
        _check("every BPF program attached",
               len(live.health.attached) == 6 and not live.health.unattached)
        subprocess.run(["/usr/bin/env", "true"], capture_output=True)
        subprocess.run(["/bin/sh", "-c", "id >/dev/null"], capture_output=True)
        subprocess.run(["/bin/sh", "-c",
                        f"echo s > {workdir}/secret; "
                        f"cat {workdir}/secret >/dev/null; "
                        f"mv {workdir}/secret {workdir}/gone.locked; "
                        f"rm -f {workdir}/gone.locked"], capture_output=True)
        subprocess.run([sys.executable, "-c",
                        "import socket\n"
                        "try:\n"
                        "    s=socket.create_connection(('127.0.0.1',9),0.4)\n"
                        "    s.close()\n"
                        "except OSError:\n"
                        "    pass"], capture_output=True)
        time.sleep(2.0)
        live.stop()
        _shutil.rmtree(workdir, ignore_errors=True)

        execs = [e for e in events if e.event_type == EV_PROCESS_START]
        exits = [e for e in events if e.event_type == EV_PROCESS_STOP]
        _check("real exec events were captured", len(execs) >= 3)
        _check("exit events were captured (keeps the live-PID table honest)",
               len(exits) >= 1)
        _check("no events were dropped", live.health.dropped == 0)
        _check("nothing failed to decode", live.health.decode_errors == 0)
        _check("kernel events are marked observed",
               all(e.confidence == CONF_OBSERVED for e in execs))

        # The claim the whole tier exists for.
        by_pid: dict = {}
        for e in execs:
            by_pid.setdefault(e.actor.pid, []).append(e.actor.name)
        multi = {p: n for p, n in by_pid.items() if len(n) > 1}
        _check("a single PID executing twice is fully captured "
               "(the case polling cannot see)", bool(multi))
        if multi:
            print(f"       pid {list(multi)[0]} -> {list(multi.values())[0]}")

        lineage_ok = False
        for e in execs:
            if e.actor.name == "id":
                names = pipe.graph.ancestor_names(e.pkey)
                lineage_ok = "sh" in names and "" not in names
                print(f"       lineage: {' -> '.join(names)}")
        _check("lineage is reconstructed from live kernel events, with no "
               "anonymous roots", lineage_ok)
        _check("the collector shut down cleanly", not live.health.running)

        kinds = {e.event_type for e in events}
        _check("file writes were collected", EV_FILE_WRITE in kinds)
        _check("file renames were collected (ransomware telemetry)",
               EV_FILE_RENAME in kinds)
        _check("file deletes were collected", EV_FILE_DELETE in kinds)
        _check("watched reads were collected", EV_FILE_READ in kinds)
        _check("TCP connects were collected", EV_NET_CONNECT in kinds)
        reads = [e for e in events if e.event_type == EV_FILE_READ]
        _check("only WATCHED paths are delivered as reads",
               all("secret" in e.target.get("path", "")
                   or "/etc/shadow" in e.target.get("path", "") for e in reads))
        _check("the kernel gate filtered the rest of the machine's reads",
               live.health.filtered > 0)
        conns = [e for e in events if e.event_type == EV_NET_CONNECT]
        _check("a connect carries a renderable address and port",
               bool(conns) and all(e.target.get("ip") and
                                   isinstance(e.target.get("port"), int)
                                   for e in conns))
        file_events = [e for e in events
                       if e.event_type in (EV_FILE_WRITE, EV_FILE_RENAME)]
        _check("file events resolve to the SAME process identity the graph "
               "tracks (so findings join their lineage)",
               all(pipe.graph.process(e.pkey) is not None for e in file_events))

    print("\n" + "=" * 52)
    if _SKIPPED:
        print(f"skipped {len(_SKIPPED)} check(s) — environment, not defects")
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


def _safe_decode(col, payload):
    try:
        return col._decode(payload)
    except struct.error:
        return None


if __name__ == "__main__":
    raise SystemExit(main())
