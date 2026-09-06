# ADR 0027 — NYX: adaptive and adversarial intelligence with a provable egress boundary

- **Status:** Proposed
- **Phase:** 8 (platform)
- **Date:** 2026-09-06
- **Plan:** [`../PLATFORM_ARCHITECTURE.md`](../PLATFORM_ARCHITECTURE.md) §4
- **Builds on:** ADR-0015 (application trust), `valkyrie/intelligence/`,
  the fleet privacy invariant in `valkyrie/fleet/protocol.py`

## Context

`PLATFORM_ROADMAP.md` states the project's central tension honestly:

> Valkyrie's strongest privacy property today is "nothing leaves your machine,
> there is no third party." The moment it manages many clients from a central
> server, **Valkyrie itself becomes the third party.**

The current answer is a convention with a test behind it: the fleet agent
reports counts and health, never domains. That is genuinely good, and it is also
the ceiling of what a convention can give. It works because the payload happens
to contain only aggregates today; nothing structurally prevents the next feature
from adding a field that ruins it.

At the same time, the single strongest cheap signal in endpoint security is
**prevalence** — "this binary exists on one machine out of 40,000" is more
predictive than most heuristics. Acquiring prevalence normally requires shipping
everyone's artefacts to one place, which is precisely the honeypot this project
refuses to build. That refusal currently costs real detection quality.

There is a third gap, shared by every product in this category: **nobody knows
whether their detections still work.** Rules rot silently — a Windows update
changes an event field, a rule stops firing, and the first person to discover it
is an attacker.

## Decision

Create **NYX** as a distinct plane with three organs and one binding rule.

> **The NYX rule.** NYX may consume raw local data. NYX may emit only derived,
> bounded, privacy-accounted signal. Nothing NYX sends off-box may be inverted to
> recover an individual observation.

### Organ one — Cognition (on-device)

Generalises `valkyrie/intelligence/` from domain statistics to entity behaviour
over the new sensor stream: per-(image, user, host) baselines, process-lineage
anomaly (score the *edge*, not the leaf), local first-seen rarity, and small
explainable sequence models. Bounded memory (count-min sketches, reservoir
sampling), and the warm-up discipline ADR-0015 already got right — trust requires
both a clean record *and* observation time, so a burst can never fast-track.

Carried over unchanged from ADR-0015: **observe-only by default**, and opt-in
enforcement may only harden an already-suspicious verdict. NYX may never turn an
allowed action into a blocked one on its own score.

**Every score emits its top three contributing factors in plain language.** A
score an analyst cannot argue with is a score an analyst will switch off.

### Organ two — Consensus (privacy-preserving collective intelligence)

Three mechanisms, in build order:

1. **Private prevalence queries.** An endpoint asks "how many peers have seen
   artefact X?" using an oblivious-PRF-blinded hash against a server-side sketch.
   The server learns a query occurred, not what was asked. Answers are bucketed
   (`1` / `<10` / `<100` / `common`) so the reply itself leaks little.
2. **Differentially-private aggregates.** Fleet statistics (technique frequency,
   rule hit rates, unusual-parent distributions) reported with calibrated noise
   against a **per-device ε budget that is tracked, displayed in the UI, and
   exhausted rather than exceeded.** A device that has spent its budget reports
   nothing further that period. The privacy cost becomes a visible, finite
   resource instead of a promise.
3. **Federated updates with secure aggregation.** Devices compute model deltas
   locally; the server can decrypt only the *sum* over a cohort of k ≥ 100, never
   an individual contribution, and no feature is emitted at all unless it clears
   a k-anonymity threshold.

### Organ three — Deception (active defence)

Canary files, honey credentials, decoy persistence objects, and — using the
resolver Valkyrie already owns — optional deceptive DNS that sinkholes known-bad
lookups to an instrumented listener so a beacon reveals its protocol and cadence
instead of merely failing. Deceptive DNS is **off by default** and carries a
documented ethical and legal note.

Deception detections are near-zero-false-positive *by construction*: legitimate
software has no reason to touch a decoy.

The same organ runs **detection assurance** — safe, signed adversary emulation
against its own host on a schedule, reporting which detections fired and which
silently did not. **A detection that has not fired in 90 days is presumed broken
until proven otherwise.**

### How the rule is enforced (this is the actual decision)

Not by review. By four mechanisms:

1. **A typed egress boundary** in a single module. There is no generic "send"
   call anywhere in `nyx/`; everything emittable is a declared type. Adding a
   field is a diff a reviewer cannot miss.
2. **A privacy-invariant fuzz suite** that pushes realistic synthetic local data
   through NYX and asserts that no raw identifier — domain, path, hostname,
   username, IP — appears in any egress payload. This generalises the existing
   `tests/test_fleet.py` invariant test from one payload to the whole plane.
3. **A tracked ε budget**, exported as telemetry and visible in the UI.
4. **An on-device transparency log** — every byte NYX has ever sent is queryable
   by the machine's owner. If the user cannot audit it, it is not privacy.

## Consequences

**Good**

- The project gets fleet-scale intelligence *and* keeps the property that makes
  it distinctive. The server becomes a third party that structurally **cannot**
  hold a browsing-history honeypot, rather than one that promises not to.
- Prevalence — the signal the local-only design was forfeiting — becomes
  available, which is a real detection-quality gain, not a marketing one.
- Deception gives high-fidelity detections that do not depend on out-detecting a
  vendor with hundreds of detection engineers.
- Detection assurance is a product surface no incumbent ships by default, and it
  is the honest answer to "how do you know it still works?"

**Costs**

- OPRFs, differential privacy, and secure aggregation are cryptography, and
  cryptography implemented casually is worse than no cryptography. These need
  vetted libraries, a written protocol spec, and external review before the
  privacy claim may be made publicly.
- A tracked ε budget means some questions become unanswerable once a device has
  spent it. That is the design working, and the UI must explain it that way
  rather than treating it as an error.
- Deception has a maintenance cost — decoys that look stale are worse than none
  — and deceptive DNS in particular has jurisdictional considerations that vary.
- NYX adds a plane that could be omitted. That is deliberate: per ADR-0025 it
  must be removable, which means it must continuously justify itself.

**Rejected alternatives**

- *Keep local-only, forgo prevalence.* Rejected: it leaves a large, cheap
  detection gain on the table permanently, and "we cannot see what the fleet
  sees" is a real weakness, not a virtue.
- *Ordinary cloud telemetry with a privacy policy.* Rejected: it is precisely the
  third-party honeypot the project exists to avoid, and a policy is not an
  architecture.
- *Ship a large ML model on the endpoint.* Rejected: unexplainable scores get
  disabled by operators, the CPU budget forbids it, and a model that cannot say
  why it fired cannot be debugged when it is wrong.
