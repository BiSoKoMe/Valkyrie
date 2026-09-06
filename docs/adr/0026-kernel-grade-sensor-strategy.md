# ADR 0026 — Kernel-grade sensor strategy (Rust, ETW/eBPF, no driver on day one)

- **Status:** Proposed
- **Phase:** 8 (platform)
- **Date:** 2026-09-06
- **Plan:** [`../PLATFORM_ARCHITECTURE.md`](../PLATFORM_ARCHITECTURE.md) §3
- **Supersedes in practice:** the "userland poller is the next step's seam" note
  in `valkyrie/process_telemetry.py`

## Context

`process_telemetry.py` is honest about what it is: a `psutil` poller that walks
the process table on an interval and can miss any process that starts and exits
between polls. Its docstring already names the successor — "real-time,
tamper-resistant capture (ETW on Windows, eBPF on Linux)."

That successor is now on the critical path, because the gap is not a rounding
error. Nearly every technique worth detecting lives in what a poller cannot see:
short-lived processes, module loads, injection into a living process, the
*ordering* of file writes during ransomware, registry persistence written and
the writing process exiting. A poller also cannot supply lineage reliably — by
the time it samples, the parent may be gone.

Meanwhile the hot path is Python. At 20k events/sec, per-event Python object
construction alone exceeds the entire CPU budget.

Two facilities that would close the biggest remaining gaps are gated on things
that are not engineering:

- **ETW-TI**, the Windows threat-intelligence provider that surfaces
  `CreateRemoteThread`, handle duplication, and credential-access primitives,
  requires the consumer to run as a Protected Process Light, which requires an
  ELAM driver signed under Microsoft's anti-malware vendor programme.
- **macOS EndpointSecurity** requires an Apple-granted entitlement, and the
  review takes months.

## Decision

**Build a separate Rust sensor process that consumes OS-native event facilities,
and ship it without a kernel driver.**

### Structure

A `sensor/` Cargo workspace (absorbing the existing `rust/valkyrie_accel`),
producing a privileged `valkyrie-sensor` binary that owns:

- **Collectors** — ETW session consumers on Windows, eBPF CO-RE programs on
  Linux, EndpointSecurity on macOS when the entitlement lands.
- **A bounded lock-free ring buffer** between collection and delivery, with an
  explicit drop counter.
- **Edge rules** — cheap compiled matchers evaluated in-process, so the highest-
  value detections fire in microseconds and keep firing with no network.
- **Enforcers** — WFP filters, process termination, file quarantine.

The sensor has **no network egress of its own**. It talks to the existing Python
agent over a shared-memory ring plus a local control socket; the agent normalizes
into the schema, correlates, and is the only component that speaks to Aegis. This
keeps the privileged component's attack surface as small as possible.

### Ordering

1. **Linux eBPF first.** No signing gate, fastest iteration, and it proves the
   whole ring-buffer-and-schema architecture in the smallest diff.
2. **Windows ETW second** — `Kernel-Process`, `Kernel-Network`, `Kernel-File`,
   `Kernel-Registry`, plus AMSI and PowerShell script-block logging.
3. **macOS last**, gated on the entitlement (apply during step 1 — the wait is
   the long pole, not the code).

### Explicitly deferred: the kernel driver

No minifilter and no WFP callout driver until the signing chain (EV certificate,
attestation signing, and for PPL the anti-malware vendor programme) is in place.
Code that would use ETW-TI is written behind a feature flag and disabled in
shipped builds.

### The poller does not die

`process_telemetry.py` is retained and documented as the **degraded fallback**
for environments where the sensor cannot load (unsupported kernel, missing
privileges, a locked-down container). It emits the same schema, and the agent
reports which collection mode is active as first-class telemetry — a machine
running in fallback mode is visibly less protected, not quietly less protected.

### Loss is telemetry

Ring drops, ETW session losses, and eBPF buffer overruns are counted, surfaced in
the UI, forwarded to Aegis, and alerted on. **A sensor that drops events silently
is worse than no sensor**, because it produces confident-looking gaps.

## Consequences

**Good**

- Real coverage: short-lived processes, module loads, injection primitives, and
  file-operation ordering all become observable.
- The 2% CPU / <0.01% loss budgets become achievable, and therefore testable.
- Detections can run at the edge, so the endpoint keeps detecting with no
  network — the offline-resilience contract from ADR-0025 gets teeth.
- The business gates (certificates, vendor programmes, Apple entitlement) are
  identified now and run as a parallel track instead of blocking engineering.

**Costs**

- Rust plus per-OS collector code is the largest single engineering investment in
  the plan, and ETW in particular is unpleasant to get right.
- Three collector implementations means three sets of platform-specific bugs and
  a real risk of schema drift between them — mitigated by the single generated
  ontology (ADR-0025) and a shared conformance test every collector must pass.
- Without a driver, some visibility (in-line pre-execution blocking, ETW-TI
  injection events) is genuinely unavailable. The documentation must say this
  plainly rather than implying parity with driver-based products.

**Rejected alternatives**

- *Optimise the Python poller (shorter interval, C extension).* Rejected: a
  faster poller is still a poller; it cannot observe ordering or lineage
  reliably, and shorter intervals buy visibility with CPU we do not have.
- *Ship a kernel driver immediately.* Rejected: an unsigned or badly-tested
  driver is a blue screen on someone's machine and an unrecoverable reputational
  event, and the signing chain does not exist yet.
- *Use an existing open-source sensor (osquery, Falco, Velociraptor) as the
  collection layer.* Genuinely tempting, and worth revisiting for Linux
  specifically. Rejected as the primary path because none of them gives the
  enforcement primitives or the sub-millisecond edge evaluation the plan
  requires, and adopting one as the core makes the platform's most important
  component something we cannot change.
