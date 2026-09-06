# ADR 0025 — Three-plane platform architecture (Valkyrie · NYX · Aegis)

- **Status:** Proposed
- **Phase:** 8 (platform)
- **Date:** 2026-09-06
- **Plan:** [`../PLATFORM_ARCHITECTURE.md`](../PLATFORM_ARCHITECTURE.md)

## Context

Valkyrie today is one Python package that does everything: DNS interception,
firewall screening, intelligence, EDR correlation, fleet reporting, the desktop
UI, and the CLI. That was the right shape while the product was "a privacy
gateway for one PC" (ADR-0017 already split it into four *processes*, but they
all share one codebase and one conceptual layer).

The stated goal is now three products with genuinely different characteristics:
an endpoint sensor comparable to a commercial EDR agent, a central analytics and
operations platform, and an intelligence layer that is the reason to choose this
over incumbents. Those three have incompatible requirements:

- The **sensor** must handle tens of thousands of events per second inside a 2%
  CPU budget, survive an attacker with administrator rights, and work for weeks
  with no network. Python cannot do the first, and the third forbids depending on
  the server.
- The **operations plane** must hold many tenants' data, be queryable, be
  audited, and evolve fast. It has no real-time constraint and every reason to be
  easy to change.
- The **intelligence layer** must consume raw local data and emit only derived
  signal. It needs a hard, auditable boundary that a shared codebase makes easy
  to erode by accident.

Building all three inside one package would guarantee that the sensor's
constraints leak into the console's velocity, and — much worse — that the
privacy boundary becomes a code-review convention rather than an architectural
fact.

## Decision

Split the platform into **three planes** with named contracts between them.

| Plane | Charter | Deployment | Hot path |
|---|---|---|---|
| **Valkyrie** | Sensor and enforcement on one machine | Privileged service on every endpoint | Rust |
| **NYX** | Learning, private collective intelligence, deception | Split: on-endpoint + fleet consensus | Rust + Python |
| **Aegis** | Data lake, detection pipeline, investigation, automation | Central, multi-tenant, self-hostable | Python/Rust services |

### Binding rules

1. **Independent usefulness.** Valkyrie must fully protect an endpoint with
   Aegis unreachable for 30 days. Aegis must be able to ingest from a sensor that
   is not Valkyrie. NYX must be removable without breaking either. Any change
   that violates one of these is rejected regardless of its convenience.
2. **One ontology.** The planes communicate only in the versioned event schema
   (`schema/`), generated into both Rust and Python from a single source of
   truth. No plane may reach into another's internal types.
3. **The NYX rule.** NYX may consume raw local data and may emit only derived,
   bounded, privacy-accounted signal. Enforced by a typed egress boundary and an
   invariant test suite, not by review — see ADR-0027.
4. **Directional authority.** Aegis may *request* response actions; Valkyrie
   decides whether to perform them, verifies the signature and the device
   binding, and always records the request. The endpoint is never a blind
   executor of a remote instruction.
5. **Tenancy is structural.** Every event and every row carries a tenant
   identifier from creation, enforced at the query layer, with a test proving
   cross-tenant reads are impossible. Tenancy is never retrofitted.

### Repository shape

```
schema/      event ontology + codegen (source of truth for all three planes)
sensor/      Rust workspace — collectors, ring buffer, enforcers, edge rules
valkyrie/    existing Python agent — orchestration, correlation, UI, CLI
nyx/         cognition, consensus (the egress boundary), deception
aegis/       ingest, store, detection engine, console, SOAR, tenancy
detections/  detection-as-code: rules + test corpora + coverage report
```

Migration is incremental and shimmed: `valkyrie/intelligence/` becomes
`nyx/cognition/`, `valkyrie/fleet/` becomes the client half of `aegis/`, each
keeping a compatibility import for one release. `valkyrie/edr/` stays — it is the
agent's *local* correlation and belongs on the endpoint, where it must keep
working offline.

## Consequences

**Good**

- The sensor's performance and resilience constraints stop contaminating the
  parts of the system that should be easy to change.
- The privacy boundary becomes a module with a type signature instead of a
  convention, which is the only form of privacy guarantee worth stating.
- Each plane can be tested, benchmarked, and released on its own cadence, and a
  third-party sensor or a third-party console becomes possible rather than
  hypothetical.
- The "works offline" property — the thing that makes an endpoint agent
  trustworthy — becomes a stated contract with a test, not an emergent accident.

**Costs**

- Three deployables instead of one: more build, more CI, more version-skew
  handling. The schema compatibility policy exists precisely to pay this cost
  deliberately rather than discover it in the field.
- Cross-plane changes now need a schema change, which is slower on purpose.
- Two languages in the tree, with generated bindings to keep honest.

**Rejected alternatives**

- *Keep one Python package and optimise.* Rejected: no amount of optimisation
  puts a Python hot path inside a 2% CPU budget at 20k events/sec, and the
  privacy boundary would remain unenforceable.
- *Rewrite everything in Rust.* Rejected: it discards ~18k lines of tested,
  working Python for correlation, UI, and orchestration, where the language
  choice earns nothing. Rust is used where its properties are required.
- *Merge NYX into Aegis.* Rejected: NYX's value is that it works on-device and
  emits nothing invertible. As a server component it becomes exactly the
  data honeypot the project has spent its whole history avoiding.
