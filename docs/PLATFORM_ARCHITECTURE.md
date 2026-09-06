# Valkyrie · NYX · Aegis — the three-plane security platform

**The engineering plan for turning this repository into a credible endpoint
security platform.**

- **Status:** Proposed (no code written against it yet)
- **Date:** 2026-09-06
- **Supersedes nothing.** It sits *above* [`DEPLOYMENT_ROADMAP.md`](DEPLOYMENT_ROADMAP.md)
  (which ships the Windows product) and [`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md)
  (which starts the fleet story). Those two remain the delivery plans for what
  exists; this document defines what the thing is *becoming* and in what order.
- **Decisions:** [ADR-0025](adr/0025-three-plane-platform-architecture.md) ·
  [ADR-0026](adr/0026-kernel-grade-sensor-strategy.md) ·
  [ADR-0027](adr/0027-nyx-adaptive-adversarial-intelligence.md)

---

## 0. How to read this

This document is written in the same no-overclaiming spirit as the audit reports
in this directory. It has three jobs:

1. **Say honestly what exists today** — measured from the code, not from the
   README's ambitions.
2. **Define the three planes** — Valkyrie, NYX, Aegis — with hard boundaries,
   named contracts, and a rule for what may never cross them.
3. **Sequence the work** so that every phase ends in something *provable*, not
   something demoed.

If you only read one section, read [§2 The honest baseline](#2-the-honest-baseline)
and [§9 The next ten working days](#9-the-next-ten-working-days).

---

## 1. The goal, stated precisely

> "Valkyrie is like CrowdStrike, NYX is a whole new thing, Aegis is basically
> Cortex."

Translated into engineering terms, that is three *planes* with different clock
speeds, different trust levels, and different failure modes:

| Plane | Role | Analogue | Runs | Language of the hot path |
|---|---|---|---|---|
| **Valkyrie** | Sensor & enforcement. Sees everything on one machine, acts on it in microseconds, survives an attacker who owns that machine. | CrowdStrike Falcon sensor | On every endpoint, as a privileged service | Rust (+ kernel facilities) |
| **NYX** | Intelligence. Learns what normal is, shares what it learns *without sharing data*, and turns the attacker's own reconnaissance into evidence. | *No direct analogue — this is the differentiator* | Split: on-endpoint cognition, fleet-wide consensus | Rust + Python |
| **Aegis** | Operations. The data lake, the detection pipeline, the investigation console, the automation. Where humans work. | Palo Alto Cortex XDR/XSIAM | Central (self-hosted or cloud), multi-tenant | Python/Rust services + columnar store |

The three are **separately deployable and separately useful**. Valkyrie must
protect a machine with Aegis unreachable for 30 days. Aegis must ingest from a
third-party sensor. NYX must be removable without breaking either. Anything that
violates that is a design bug.

### What "good" actually means

"Be a very good cybersecurity tool" is not a feature list; it is four measurable
properties. Every phase below is scored against them:

1. **Visibility** — what fraction of attacker-relevant activity is observed, and
   with what loss rate under load. *Measured*, not asserted.
2. **Detection quality** — true positives on a published adversary corpus, and
   false positives per endpoint per week on clean machines. Both numbers, always
   together. A detection rate without an FP rate is marketing.
3. **Resilience** — does the sensor keep working when the attacker is
   administrator, and does the platform keep working when the network is gone.
4. **Trustworthiness** — the tool is the most privileged thing on the box. Its
   own attack surface, supply chain, and privacy invariants must be auditable.

---

## 2. The honest baseline

Measured from the tree as of this document: ~18k lines of Python across
`valkyrie/`, ~7k lines of tests, 162 lines of Rust, 24 ADRs, a working Windows
installer pipeline.

### What is genuinely built and good

- **A real DNS control point.** `dns_interceptor.py`, `resolver.py`,
  `blocklist.py`, `firewall.py` — 572k-domain blocklist, IP-range firewall,
  bogon never-block safety, an ipset-style Rust accelerator. This is a working,
  tested enforcement point, not a toy.
- **A normalized event schema** (`telemetry.py`) that is already OCSF-*inspired*
  and already the seam new collectors are meant to emit into. This is the single
  most valuable existing asset for everything below.
- **A correlation layer with the right shapes** (`edr/schema.py`,
  `edr/engine.py`): Detection → Incident → timeline → ResponseAction, with
  dry-run-first responses and an audit trail. The data model is sound; only the
  inputs are thin.
- **A learning layer in embryo** (`intelligence/`): baselines, anomaly scoring,
  co-occurrence, a threat graph, and a per-application trust score that is
  observe-only by default. This is NYX's seed crystal.
- **A privacy invariant with a test behind it** (`fleet/protocol.py` +
  `tests/test_fleet.py`): the fleet agent reports counts and health, never
  domains. *This invariant is the platform's most defensible idea and §6 turns it
  into a mathematical guarantee rather than a code-review convention.*
- **Engineering hygiene** — ADRs for real decisions, honest "scope, honestly"
  disclaimers, a test-gate CI, a reproducible installer build.

### What is missing for the stated goal

| Gap | Today | Why it blocks the goal |
|---|---|---|
| **Kernel-grade telemetry** | `process_telemetry.py` is a `psutil` poller. It misses any process that starts and exits between polls. | Every serious attack chain lives in the gap. No poller detects process injection, module loads, token theft, or file encryption ordering. |
| **Sensor performance floor** | The hot path is Python. | An endpoint sensor must handle 10k+ events/sec at <2% CPU. Python cannot, and no amount of optimisation changes that. |
| **Tamper resistance** | An ordinary Windows service. | An attacker with SYSTEM stops the service and the EDR is gone, silently. |
| **Prevention** | Blocking is DNS/IP only; process response is kill-after-the-fact. | "EDR" without pre-execution or in-line blocking is detection-and-notify. |
| **Detection engineering** | ~7 hand-written detection classes in `edr/builtin.py`. | CrowdStrike-class means hundreds of versioned, tested, ATT&CK-mapped detections with a regression corpus — a *pipeline*, not a file. |
| **Central analytics** | `fleet/` reports health counts to a dashboard. | Cortex-class means a queryable event lake across endpoints, cross-host correlation, and automation. None of that exists. |
| **Cross-platform** | Windows-first with Linux courtesy paths. | Aegis-class platforms are judged on Windows + Linux + macOS parity. |
| **Identity of the sensor's own trust** | Plugins are SHA-256 allowlisted (good); the agent↔server channel is Ed25519-signed (good); but there is no device identity, key rotation, or attestation. | Multi-tenant response authority requires cryptographic device identity, not a bearer token. |

**Fair summary:** what exists is an excellent *network-layer privacy and
detection gateway* with a well-shaped EDR data model on top. The distance to the
goal is not a rewrite — it is (a) a real sensor underneath the existing schema,
(b) a real analytics plane above it, and (c) NYX in between as the reason to
choose this over the incumbents.

---

## 3. Plane 1 — Valkyrie: the sensor and enforcement plane

**Charter:** *See everything that happens on this machine, decide in
microseconds, act, and keep doing it while an attacker with administrator rights
is actively trying to stop you.*

### 3.1 Architecture

The existing multi-process split (ADR-0017: service / UI / CLI / updater) stays.
One process is added below all of them, and it is not Python:

```
┌──────────────────────────────────────────────────────────────┐
│  valkyrie-sensor  (Rust, privileged, no network egress)       │
│  ├── collectors:  ETW (Win) │ eBPF CO-RE (Linux) │ ES (mac)   │
│  ├── ring buffer: lock-free MPSC, bounded, loss-counted       │
│  ├── edge rules:  compiled matchers evaluated in-process      │
│  └── enforcers:   WFP filters │ process kill │ file quarantine│
└───────────────┬───────────────────────────────────────────────┘
                │  shared-memory ring + control socket (local only)
┌───────────────▼───────────────────────────────────────────────┐
│  valkyrie-agent  (Python, existing valkyrie/ package)         │
│  ├── normalization → TelemetryEvent  (existing schema, v2)    │
│  ├── NYX cognition hooks                                      │
│  ├── EDR correlation (existing edr/engine.py)                 │
│  ├── local store + retention (existing store.py)              │
│  └── Aegis forwarder (queue, backpressure, offline spool)     │
└───────────────────────────────────────────────────────────────┘
```

The boundary is deliberate: **Rust owns the hot path and anything that must not
fail; Python owns orchestration, correlation, UI, and anything that benefits
from being easy to change.** The existing `rust/valkyrie_accel` crate is the
starting point for the workspace, not a curiosity.

### 3.2 Telemetry coverage targets

Coverage is the product. This is the target set, in the order it should be
built, with the OS facility for each:

| Signal | Windows | Linux | macOS |
|---|---|---|---|
| Process exec / exit / lineage | ETW `Microsoft-Windows-Kernel-Process` | eBPF tracepoint `sched_process_exec` | EndpointSecurity `ES_EVENT_TYPE_NOTIFY_EXEC` |
| Command line + env + integrity level | ETW + `NtQueryInformationProcess` | `/proc` + eBPF args | ES exec args |
| Module / image load | ETW `ImageLoad` | eBPF `security_mmap_file` | ES `MMAP` |
| File create/write/rename/delete | Minifilter *or* ETW `Kernel-File` | eBPF LSM / fanotify | ES `CREATE/WRITE/RENAME` |
| Registry | ETW `Kernel-Registry` | n/a | n/a |
| Network connect / listen / DNS | WFP + existing DNS interceptor | eBPF `kprobe:tcp_connect` | Network Extension |
| Script content | AMSI provider + PowerShell script-block ETW | n/a (shell audit) | n/a |
| Auth / logon | Security event log subscription | PAM/audit | ES auth events |
| Injection primitives | ETW-TI (`CreateRemoteThread`, handle ops) | eBPF `ptrace`, `process_vm_writev` | ES |

Two of these have **real-world gates that are not engineering problems** and must
be planned for, not discovered late:

- **ETW-TI** (the threat-intelligence provider that reveals injection and
  credential access) requires the consuming process to run as a Protected
  Process Light (PPL), which requires an ELAM driver signed under Microsoft's
  anti-malware vendor programme. Plan: build against ETW-TI behind a feature
  flag, ship without it, and treat the vendor programme as a business track.
- **macOS EndpointSecurity** requires an Apple entitlement granted by request.
  Plan: apply early; the review takes months. Until then macOS is
  network-and-process-poller only, and the docs say so.

### 3.3 Non-negotiable engineering budgets

These become CI gates, not aspirations:

| Budget | Target | How it is measured |
|---|---|---|
| CPU, steady state | < 2% of one core | 1-hour soak on a scripted-workload VM |
| CPU, under build load | < 8% of one core | Chromium/kernel compile as the workload |
| Resident memory | < 150 MB sensor + < 250 MB agent | RSS sampled at 1 Hz |
| Event loss | < 0.01% under 20k events/sec | Ring-buffer drop counter, exported as telemetry |
| Added exec latency (enforcement on) | < 1 ms p99 | Synthetic exec loop |
| Time to detect → contain | < 5 s local, < 30 s via Aegis | Purple-team harness (§8) |

**A sensor that drops events silently is worse than no sensor.** Loss counters
are first-class telemetry, surfaced in the UI and alerted on in Aegis.

### 3.4 Self-protection and tamper resistance

Ordered by cost, cheapest first — do them in this order:

1. **Watchdog pair** — sensor and agent each supervise the other; either one
   dying is itself a high-severity detection reported to Aegis.
2. **Service ACL hardening + recovery policy** (partly done in the installer):
   deny stop/delete to non-TrustedInstaller principals.
3. **Configuration and rule-pack signing** — the sensor refuses unsigned policy,
   extending the existing plugin-trust decision (ADR-0009) to all inputs.
4. **Tamper detections as content** — service stop, driver unload, ETW session
   disable (`logman stop`), event-log clear, `bcdedit` safe-boot, Defender
   exclusion writes: each is a detection, and each is sent *before* acting.
5. **Uninstall protection** — removal requires a token issued by Aegis.
6. **PPL / ELAM** — the real answer, gated on the anti-malware vendor programme.

Honesty rule for the docs: until step 6 exists, the README says *"an attacker
with SYSTEM can stop the sensor; we detect and report the attempt, we do not
prevent it."*

### 3.5 Response and containment

Extends the existing `edr/response.py` (dry-run-first, audited) with real
primitives:

- **Network isolation** — WFP filters that drop everything except the Aegis
  channel and an operator-defined allowlist. Must be reversible from the local
  console with a signed break-glass token, and must auto-expire.
- **Process termination and tree termination**, with lineage recorded first.
- **File quarantine** — move to an encrypted, ACL'd vault; restorable; hash and
  original path recorded.
- **Registry / persistence rollback** — revert autoruns, services, scheduled
  tasks created within an incident window.
- **Remote response session** — a constrained, fully-recorded command channel.
  Every command is signed, every byte is transcript-logged to Aegis, and the
  allowed command set is a policy, not a shell.

Each primitive ships with: a dry-run mode, an undo, an audit record, and a test
that proves the undo works.

---

## 4. Plane 2 — NYX: adaptive and adversarial intelligence

**Charter:** *Make the platform get smarter as it runs, make the fleet smarter
than any one machine — without ever centralising raw data — and make the
attacker's own reconnaissance produce the evidence that convicts them.*

This is the plane with no incumbent equivalent, so it needs the sharpest
definition. NYX is **three organs with one rule**.

> **The NYX rule:** *NYX may consume raw local data. NYX may emit only derived,
> bounded, privacy-accounted signal. Nothing NYX sends off-box may be inverted to
> recover an individual observation.* This rule is enforced by tests, not by
> convention (§4.4).

### 4.1 Organ one — Cognition (on-device learning)

Grows `intelligence/` from domain-level statistics into entity-level behavioural
modelling over the new sensor stream:

- **Entity baselines** — per (process image, user, host) profiles: which
  binaries it spawns, which paths it writes, which ports it opens, at which
  hours. Learned online, bounded memory (count-min + reservoir sampling), warm-up
  period before any score is trusted (the app-trust engine already gets this
  right — generalise its "time *and* evidence" rule).
- **Lineage anomaly** — score the *path* through the process tree, not the leaf.
  `winword.exe → cmd.exe` is the classic; the general form is "an edge this
  parent has never produced, from a parent that rarely produces edges at all."
- **Rarity as a first-class signal** — the strongest cheap signal in endpoint
  security is *"how many machines have ever seen this?"* Locally this is
  first-seen tracking; fleet-wide it is Organ two.
- **Sequence scoring** — a small, explainable model (Markov/n-gram over event
  types, not a black box) over the last N events of a lineage.
- **Explainability is mandatory.** Every NYX score emits the top three
  contributing factors in plain language. A score a human cannot argue with is a
  score a human will disable.

Design constraint carried over from the existing code and worth keeping: **NYX is
observe-only by default**, and enforcement is opt-in and can only ever harden an
already-suspicious verdict, never turn an allow into a block on its own.

### 4.2 Organ two — Consensus (privacy-preserving collective intelligence)

The property that makes cloud-backed EDR good is *prevalence*: a binary seen on
one machine out of 300,000 is inherently suspicious. The property that makes it
distasteful is that acquiring prevalence normally means shipping everyone's data
to one place. NYX gets the first without the second.

Three mechanisms, in build order:

1. **Private prevalence queries.** An endpoint asks "how many peers have seen
   artefact X?" without revealing X, using an oblivious-PRF-blinded hash against
   a server-side sketch. The server learns that *a* query happened, not what was
   asked. Answers are bucketed (`1`, `<10`, `<100`, `common`) so the reply itself
   carries little information.
2. **Differentially-private aggregate reporting.** Fleet-level statistics
   (technique frequencies, rule hit rates, unusual-parent distributions) are
   reported with calibrated noise and a per-device privacy budget (ε) that is
   tracked, displayed in the UI, and exhausted rather than exceeded. A device
   that has spent its budget reports nothing further that period. **The privacy
   cost is a visible, finite resource, not a promise.**
3. **Federated model updates with secure aggregation.** Devices compute model
   deltas locally; the server can only decrypt the *sum* across a minimum cohort
   (k ≥ 100), never an individual contribution. Combined with a k-anonymity
   threshold on any emitted feature, a signal that only one machine in the fleet
   produced never leaves it.

This directly generalises the existing fleet privacy invariant ("counts, never
domains") into something provable, and it is the honest answer to
`PLATFORM_ROADMAP.md`'s stated core trade-off — *"the moment it manages many
clients from a central server, Valkyrie itself becomes the third party."* With
Organ two, the server is a third party that **cannot** hold a browsing-history
honeypot, because it never receives invertible data.

### 4.3 Organ three — Deception (active defence)

The cheapest high-fidelity detections in existence, because legitimate software
never touches a decoy:

- **Canary files** in user and share paths, with content that is uninteresting
  and access that is instrumented. Read = medium. Encrypt/rename = critical
  ransomware signal, and the response is immediate containment.
- **Honey credentials** — fake domain accounts and stored secrets planted where
  credential dumpers look. Any authentication attempt with them is, by
  construction, an attacker.
- **Decoy registry keys, services, and scheduled tasks** shaped like the targets
  enumeration tools look for.
- **Deceptive DNS** — Valkyrie already owns the resolver. Instead of `NXDOMAIN`
  for known-bad, optionally answer with a sinkhole address on an instrumented
  listener, so the malware's beacon *reveals its protocol, cadence, and payload*
  instead of just failing. Off by default; a deliberate, documented choice with
  a legal/ethical note.
- **Detection assurance** — NYX continuously runs safe, signed adversary
  emulation (Atomic Red Team-style) against its own host on a schedule, and
  reports *which detections fired and which silently did not*. **A detection that
  has not fired in 90 days is presumed broken until proven otherwise.** No
  incumbent gives customers this by default; it is a genuinely new product
  surface.

### 4.4 How the NYX rule is enforced

Not by review — by four mechanisms:

1. **A typed egress boundary.** Everything NYX may emit is a declared type in
   one module. There is no generic "send" call. Adding a field is a diff a
   reviewer cannot miss.
2. **A privacy-invariant test suite** that fuzzes realistic local data through
   NYX and asserts no raw identifier (domain, path, hostname, username, IP)
   appears in any egress payload — the generalisation of the existing
   `tests/test_fleet.py` invariant test.
3. **A tracked ε budget** per device, exported as telemetry and shown in the UI.
4. **A local transparency log** — every byte NYX has ever sent is queryable on
   the device by its owner. If the user cannot audit it, it is not privacy.

---

## 5. Plane 3 — Aegis: the operations plane

**Charter:** *Turn a fleet's worth of events into a small number of true stories,
give a human everything needed to resolve each one, and automate the parts that
should not need a human.*

### 5.1 Data plane

```
sensor → agent (normalize, batch, compress) → [offline spool] → Aegis ingest
   → validate + enrich + tenant-tag → hot store (columnar) → warm → cold (object)
```

- **Ingest:** mTLS, per-device identity, schema validation, backpressure, and
  idempotency keys. It must reject malformed events loudly rather than storing
  garbage — an ingest that accepts anything becomes a query surface nobody
  trusts.
- **Store:** start with **DuckDB/Parquet** (single-node, embeddable, honest
  about scale), with the query layer abstracted so **ClickHouse** is a
  configuration change when a tenant outgrows it. Do not start with ClickHouse;
  do not start with SQLite for analytics.
- **Retention tiers** and per-tenant retention policy, because retention is a
  contractual and legal object, not a config default.
- **Offline resilience:** the agent spools to a bounded on-disk queue and
  survives a multi-day Aegis outage without losing the events that matter
  (severity-prioritised eviction, never FIFO-drop-the-critical).

### 5.2 Detection-as-code

This is the difference between "we have some detections" and "we have a
detection capability," and it is a *pipeline*, not a directory:

- **Rules live in git** under `detections/`, in two dialects: **Sigma** (for
  portability and community content) and a small native DSL for stateful,
  cross-event logic Sigma cannot express.
- **Every rule carries mandatory metadata:** ATT&CK technique, data sources
  required, severity, confidence, known false positives, and a link to the test
  that proves it fires.
- **Every rule has a test corpus** — recorded event sequences (true positives
  from emulation, and *clean* sequences that must not fire). CI runs every rule
  against the whole corpus on every change. **A rule without a negative test is
  not merged.**
- **Rule packs are versioned and signed**, and deploy to two places: cheap
  matchers compiled down to the sensor's edge evaluator (low latency, works
  offline), and stateful/cross-host rules evaluated in Aegis.
- **Coverage is visible** — an ATT&CK matrix rendered from rule metadata,
  showing what is covered, what is covered *only* by a fragile signal, and what
  is not covered at all. Publishing your gaps internally is how they get closed.

### 5.3 Investigation and the console

- **Attack story** — the existing Incident model, extended across hosts: one
  story, a causal graph, a timeline, the process tree, and the exact evidence
  for each node. The correlation logic in `edr/engine.py` is the right seam.
- **Query** — a real query surface over the event lake, with saved hunts
  (already a concept in `edr/hunt.py`) promoted to shareable, parameterised,
  scheduled hunts that can become detections in one click.
- **Triage ergonomics** matter more than they sound: bulk actions, similar-alert
  grouping, "why did this fire" on every alert, and a one-keystroke path from
  alert to the raw events behind it.
- **Multi-tenancy and RBAC** from the first line of code — tenant ID in every
  row, enforced at the query layer, with a test that proves cross-tenant reads
  are impossible. Retrofitting tenancy is a rewrite.
- **Audit log** — every operator action, every response, every rule change,
  append-only.

### 5.4 Automation (SOAR)

- **Playbooks** as versioned YAML DAGs: trigger → conditions → actions →
  approval gates → verification.
- **Dry-run first, always** — the pattern `edr/response.py` already establishes,
  raised to the platform level: every playbook can be simulated against a past
  incident and shows exactly what it would have done.
- **A blast-radius limiter** — a playbook that would isolate more than N
  endpoints in M minutes stops and asks. Automation that can take down a fleet
  is a self-inflicted incident waiting to happen.

### 5.5 Trust model

- **Per-device identity:** an Ed25519 keypair generated on the device at
  enrollment, private key never leaves it, public key bound to the device record.
  This replaces bearer tokens (the current `fleet/protocol.py` model) for
  anything authorising response.
- **Signed commands** with nonce + expiry + device binding (extends the existing
  signed remote-response channel) and a strict replay window.
- **Key rotation** and **revocation** designed in from the start.
- **Two-person rule** available for destructive fleet-wide actions.

---

## 6. Cross-cutting contracts

The three planes are only real if the contracts between them are.

### 6.1 The event ontology (the single most important artifact)

`valkyrie/telemetry.py` becomes **`schema/` — a versioned, language-neutral event
ontology**, aligned to **OCSF** where OCSF has a class and extending it
explicitly where it does not.

- Defined once (JSON Schema), with **generated** Rust structs and Python
  dataclasses — never hand-maintained in two languages.
- **Versioned with a compatibility policy:** additive changes are minor; any
  removal or retype is major and requires a translation shim. The sensor, agent,
  and Aegis will run different versions in the field simultaneously, forever.
- Every event carries: tenant, device ID, sensor version, schema version,
  monotonic sequence number, and the collector's confidence in its own data.

### 6.2 Time

Endpoint clocks are wrong and attackers change them. Every event gets both host
wall-clock and a monotonic boot-relative timestamp; Aegis records ingest time;
clock skew is estimated per device and stored. Timeline correctness is a
correctness property, not a display detail.

### 6.3 The repository layout this implies

```
schema/         event ontology + codegen (source of truth)
sensor/         Rust workspace: collectors, ring buffer, enforcers, edge rules
valkyrie/       existing Python agent — orchestration, correlation, UI, CLI
nyx/            cognition, consensus (egress boundary lives here), deception
aegis/          ingest, store, detection engine, console, SOAR, tenancy
detections/     detection-as-code: rules + test corpora + coverage report
tests/          existing suite + purple-team harness + privacy invariants
```

Move deliberately: `valkyrie/intelligence/` becomes `nyx/cognition/` and
`valkyrie/fleet/` becomes the client half of `aegis/`, each with a compatibility
shim for one release. The existing `edr/` package stays where it is — it is the
agent's local correlation and it belongs on the endpoint.

---

## 7. The roadmap

Seven phases. Each has **exit criteria that are measurements or tests**, never
"implemented." Durations assume a small team and are deliberately not promises.

### Phase A — Foundations and truth (the schema and the harness)

*Nothing else is worth building until measurement exists.*

- `schema/` v1 with codegen for Rust + Python; existing `TelemetryEvent`
  migrated behind it with a compatibility shim.
- Cargo workspace at `sensor/`, absorbing `rust/valkyrie_accel`.
- **Performance harness** — the six budgets in §3.3, runnable locally and in CI,
  producing a tracked number per commit.
- **Purple-team harness** — a scripted runner that executes safe adversary
  emulation on a disposable VM and reports which detections fired.
- Threat model document for the platform itself (STRIDE over the three planes),
  and a supply-chain baseline: pinned dependencies, SBOM, reproducible builds.

**Exit:** CI publishes a performance number and a detection-coverage number on
every commit, and both are visible on a dashboard. Neither may regress silently
again.

### Phase B — Real eyes (the sensor)

- Rust sensor process with the shared-memory ring and control socket.
- **Linux eBPF CO-RE first** — faster to iterate, no signing gate, and it proves
  the architecture. Process exec/exit/lineage, module load, file write, network
  connect.
- **Windows ETW consumer second** — the same event set from
  `Kernel-Process`/`Kernel-Network`/`Kernel-File`/`Kernel-Registry` + AMSI +
  script-block logging.
- Loss accounting, backpressure, and graceful degradation under overload.
- `process_telemetry.py`'s poller becomes the documented fallback for
  environments where the sensor cannot load.

**Exit:** on both OSes, the purple-team harness shows ≥90% of emulated
techniques produce *observable telemetry* (detection comes later), at <0.01%
loss and inside the CPU budget. The psutil poller is no longer the primary path
on either OS.

### Phase C — Aegis v1 (the plane humans work in)

- Ingest service (mTLS, per-device identity, validation, backpressure).
- DuckDB/Parquet store with tiering, tenancy enforced at the query layer.
- Detection-as-code pipeline: Sigma + native DSL, mandatory metadata, corpus
  tests in CI, signed rule packs, ATT&CK coverage report generated from metadata.
- Console v1: alerts → incidents → attack story → raw events; saved hunts;
  audit log; RBAC.
- Agent forwarder with a bounded, severity-prioritised offline spool.

**Exit:** a cross-tenant read is impossible (proven by test); a detection can go
from idea → rule → tested → signed → deployed to an endpoint in under an hour;
an analyst can answer "what did this machine do in the five minutes before the
alert" in under 30 seconds.

### Phase D — NYX v1 (cognition and deception)

- Cognition: entity baselines, lineage anomaly, local rarity, sequence scoring —
  all explainable, all observe-only by default.
- Deception kit: canary files, honey credentials, decoy persistence objects,
  optional deceptive DNS.
- Detection assurance: scheduled self-emulation, and a **"stale detection"
  report** in the console.

**Exit:** deception detections run at zero false positives across a 30-day clean
fleet soak; every NYX score renders a human-readable "why"; the assurance report
correctly identifies deliberately-broken detections seeded by the test.

### Phase E — Prevention and response

- WFP network isolation with auto-expiry and signed break-glass.
- Process/tree termination, file quarantine with restore, persistence rollback.
- Recorded remote response sessions with a policy-constrained command set.
- SOAR playbooks with dry-run, approval gates, and the blast-radius limiter.
- Sensor self-protection steps 1–5 from §3.4.

**Exit:** every response primitive has a tested undo; a full detect → contain →
verify → restore cycle runs unattended in the harness in under 30 seconds; a
simulated "playbook gone wrong" is stopped by the limiter.

### Phase F — NYX consensus (the differentiator, done properly)

- Private prevalence queries (OPRF-blinded sketches).
- Differentially-private aggregate reporting with a tracked, visible ε budget.
- Federated model updates with secure aggregation and a k ≥ 100 cohort minimum.
- The four enforcement mechanisms of §4.4, including the on-device transparency
  log.

**Exit:** an adversarial test — given full access to everything the server
receives from a device — cannot recover any individual observation; the privacy
invariant suite passes against fuzzed realistic data; a new-artefact rarity
signal measurably improves detection on the corpus.

### Phase G — Assurance, trust, and the parts that are not code

- Third-party-evaluation readiness (run the public ATT&CK Evaluations emulation
  plans against it and publish the honest result, including misses).
- Code signing: EV certificate, Authenticode across all binaries, attestation
  signing for any driver, and the anti-malware vendor programme application for
  PPL/ETW-TI.
- macOS EndpointSecurity entitlement (apply during Phase B — the wait is long).
- External security review of the sensor and the ingest path. The EDR is the
  most privileged software on the machine; treat its own vulnerabilities as
  critical-by-default.
- Documented incident response process for a vulnerability in Valkyrie itself.

**Exit:** a published, honest evaluation result with the misses named.

---

## 8. How quality is proven

The single practice that separates real security products from impressive ones:

- **Continuous purple-teaming.** Every merge runs adversary emulation and
  reports the detection delta. A PR that reduces coverage fails.
- **Both numbers, always.** Detection rate is meaningless without false
  positives per endpoint per week from a clean-fleet soak. Every release note
  carries both.
- **A negative corpus.** Recorded clean activity from real developer, office,
  and server workloads. Rules are tested against it. This is what stops the
  slow slide into an unusable alert firehose.
- **Chaos for the sensor.** Kill it, starve it of memory, flood it at 100k
  events/sec, corrupt its ring, and revoke its network. It must degrade
  predictably and say so.
- **A stated FP policy.** A detection whose FP rate exceeds its budget is
  disabled automatically and reported, not left on because someone is attached
  to it.

---

## 9. The next ten working days

Concrete, ordered, and each one is a day or two of work — the point is to start
where the leverage is, not where the excitement is.

1. **Freeze the schema.** Move `telemetry.py` to `schema/events.v1.json` +
   codegen. One afternoon of design, and every later phase gets cheaper.
2. **Stand up the performance harness** against the *current* code, so today's
   numbers are on record before anything changes.
3. **Stand up the purple-team harness** with ten Atomic Red Team techniques and
   record the honest baseline (it will be low — that is the point).
4. **Create the Cargo workspace** at `sensor/`, move `valkyrie_accel` into it,
   and get an empty `valkyrie-sensor` binary building in CI on Linux + Windows.
5. **Ship one real eBPF collector** — `sched_process_exec` → ring → agent →
   existing `TelemetryEvent` → existing EDR engine. End to end, one signal. This
   proves the whole architecture in the smallest possible diff.
6. **Write the threat model** for the three planes. Two hours, high value,
   changes design decisions before they harden.
7. **Convert the seven detections in `edr/builtin.py`** into the
   detections-as-code format, with metadata and negative tests. Small enough to
   finish, and it establishes the pattern everything else follows.
8. **Add the privacy-invariant fuzz test** generalising `tests/test_fleet.py` —
   this is the guardrail that lets NYX be built safely later.
9. **Write ADR-0025/0026/0027** (drafted alongside this document) and get the
   three-plane boundary agreed before code assumes otherwise.
10. **Update the README's scope section** to describe the three planes and to
    keep the "scope, honestly" discipline that already makes this project
    credible.

---

## 10. What this plan deliberately does not promise

In the tradition of `PLATFORM_ROADMAP.md`'s "not-buildable" section:

- **It will not beat CrowdStrike on detection content.** Their advantage is
  hundreds of detection engineers and telemetry from millions of endpoints.
  Ours must be *architecture*: provable privacy, detection assurance, and
  deception — things they structurally will not ship.
- **Kernel drivers are a business gate, not a coding gate.** EV certificates,
  attestation signing, and the anti-malware vendor programme all require a legal
  entity and time. Build behind flags; do not block on them.
- **Cloud multi-tenancy is an operations commitment.** Running Aegis for other
  people means on-call, breach liability, and compliance. Self-hosted-first is
  the honest default, and it also happens to be the privacy-preserving one.
- **No auto-apply of updates until the signing chain is complete** — this
  repository already made that decision correctly, and it stands.
- **Anything not yet built says so in the README.** The reason to trust this
  project is that its documentation has never lied about what it is. That is the
  asset most easily lost and least easily regained.
