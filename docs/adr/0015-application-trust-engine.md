# ADR 0015 — Application trust engine (zero-trust per-application reputation)

- **Status:** Accepted (module + facade wiring + opt-in enforcement + tests)
- **Phase:** 4 (zero-trust posture)
- **Date:** 2026-07-13

## Context

The platform's stated **Zero-Trust philosophy** is explicit:

> Every application starts with zero trust. Trust is earned through observation.
> Applications receive increasing trust only after demonstrating consistent
> legitimate behaviour. Policies become more restrictive when behaviour changes.

Until now this had **no primitive in the codebase**. Every decision is made
*per-domain*: the DNS pipeline classifies a name, the firewall classifies an IP,
the EDR engine correlates detections into incidents. Nothing carried a
*per-application track record*. A brand-new, never-seen binary and a browser with
30 days of clean history were treated identically at the point of decision, and a
process that had already been caught reaching a C2 got no lasting "demerit" that
made its *next* borderline request more suspicious.

That is the missing coherence layer, and it is the single highest-value
*foundational* improvement available — not a new sensor, but a way to make the
sensors Valkyrie already has add up to a per-application judgement the whole
platform can consult.

## Decision

Add `valkyrie/intelligence/app_trust.py` — `AppTrustEngine` — a per-application
reputation score derived **entirely from the DNS-decision stream Valkyrie already
produces**. It adds no new sensing and sends nothing off the machine; it is a
local aggregation of existing signals.

### Architecture

- **Identity.** Applications are keyed by normalized process *name* — the
  identity granularity available in the live event fan-out (`process_name`).
  Empty/unknown names collapse to a single `"<unknown>"` bucket that, being
  unattributable, never earns trust.
- **Learning path (passive).** `start()` subscribes the engine to
  `Store.subscribe` — the same committed-event feed the EDR engine consumes — so
  it learns from the *final* logged decision on the Store writer thread. The DNS
  decision path is fully decoupled: it only ever *queries* trust, never updates
  it, so there is no feedback coupling inside a single request.
- **Scoring (asymmetric — earn slow, lose fast).** Per event:
  - clean `allowed` → `trust += REWARD·(1−trust)` (diminishing gain, asymptotes
    to 1.0; reaching the trusted threshold takes dozens of clean events),
  - `flagged` → `trust −= FLAG_PENALTY` (moderate),
  - `blocked`/`behavioral` → `trust −= BLOCK_PENALTY` (large — one block roughly
    halves an app's trust).
  The asymmetry *is* "policies become more restrictive when behaviour changes":
  hard to become trusted, easy to stop being trusted.
- **Tiers with an observation-age gate.** `untrusted` / `observing` / `trusted`.
  Crucially, an app cannot reach `trusted` — however high its score — until it
  has been observed for `APP_TRUST_MIN_TRUST_AGE_SECONDS` (24h). A burst of clean
  lookups in one minute must not fast-track trust; trust is earned *over time*.
- **Persistence.** Follows the `BaselineLearner` pattern exactly: an `app_trust`
  table in the same SQLite DB, batched by a background flush thread. In zero-log
  RAM mode the table lives in RAM only, so trust never touches disk.
- **Facade.** `Intelligence` gains `app_trust_tier()`, `app_trust_assess()`,
  `app_trust_report()`, an `app_trust` block in `status()`, and a
  `signal_health` row. `app_trust_tier()` returns `"untrusted"` on any error —
  the safe, aggressive default.

### Enforcement (opt-in, default OFF)

A trust score that nothing consults is a dashboard number, not security. So the
DNS pipeline consults it — but conservatively and behind a flag. In
`dns_interceptor._apply_app_trust`, when `config.APP_TRUST_ENFORCE` is on and a
verdict is **already `flagged`** and the emitting app is **`untrusted`**, the
verdict is escalated `flagged → blocked`. It **never** touches an `allowed`
decision, so it cannot break working software; it only hardens the response to
*already-suspicious* activity from apps with *no earned trust* — precisely "assume
unknown software is suspicious until proven otherwise." The escalated block is
**app-scoped** (this untrusted process), not a claim that the *domain* is bad, so
it is deliberately **not** written into domain intelligence.

`APP_TRUST_ENFORCE` defaults to `False`, so the committed default behaviour is
byte-for-byte unchanged; the engine observes and scores only. Enforcement is an
operator opt-in, matching how the codebase already gates risky behaviour
(`--strict`, no-leak mode, the plaintext-bind guard).

### Threat model

- **What it defends against.** Untrusted/newly-introduced software probing the
  network: a dropper or PUP whose first suspicious (`flagged`) lookup is hardened
  to a block instead of merely logged; a previously-clean app that starts getting
  blocked destinations and consequently loses trust, so its subsequent borderline
  requests are treated more harshly.
- **Assumptions / limits (stated honestly).** Identity is by process *name*,
  which is **spoofable** — malware naming itself `chrome.exe` inherits nothing
  automatically (trust is per observed identity, and a fresh identity starts at
  zero), but a process masquerading as an already-trusted name could ride its
  reputation. Path/hash-based identity (as the plugin trust gate already does
  with SHA-256) is the roadmap hardening. The engine sees only what the DNS
  stream sees; a purely no-DNS, hard-coded-IP actor is covered by the network
  collector (ADR-0014), not here.
- **Abuse / self-DoS.** Because enforcement only ever escalates *flagged*
  verdicts, a mistaken low reputation can at worst block traffic that was already
  deemed suspicious — never traffic that would have been allowed. Default-off
  eliminates the risk entirely for anyone who does not opt in.

### Privacy analysis

**Net-neutral-to-positive, zero new exposure.** The engine collects **no new
data** and makes **no new outbound requests** — it is a pure function of the local
DNS-decision events that already exist. State is per-application counters and a
float, stored in the same local SQLite DB, and it honours zero-log RAM mode
(nothing to disk). No domains leave the machine; the score is derived locally and
consumed locally. This is the strongest possible privacy posture for a new
feature: it can only *reduce* what leaves the machine (by hardening untrusted
apps), never increase it.

### Security analysis

Positive. It gives the platform its first durable per-application memory of
misbehaviour and its first enforcement of the zero-trust rule that unknown
software is suspicious until proven otherwise. `app_trust_tier()` fails safe
(returns `untrusted`) and every ingest path is exception-isolated so trust
accounting can never take down the writer thread or the DNS path.

### Compatibility analysis

None by default. The engine is additive (observe-only) and enforcement is
opt-in and default-off, so existing behaviour is unchanged. The new SQLite table
is created with `CREATE TABLE IF NOT EXISTS`, so existing databases migrate
transparently. No public signatures changed; only additive methods were added to
the `Intelligence` facade and the interceptor.

### Benchmarks

`scripts/bench_app_trust.py` (500 apps, 200k iterations, this environment):

- `observe()` (Store writer thread, once per committed decision): **~2.6 µs/call
  (~0.38 M ops/s)** — far beyond any realistic DNS event rate, and off the DNS
  latency path.
- `tier()` (DNS handler thread, only for flagged decisions when enforcement is
  on): **~0.64 µs/call (~1.56 M ops/s)** — negligible against network latency.

Both are pure in-memory dict operations under a short lock; the benchmark also
serves as a regression guard (fails if either exceeds 20 µs).

## Change report

- **What changed:** new `valkyrie/intelligence/app_trust.py`; `config.py`
  (`APP_TRUST_*` tunables); `intelligence/__init__.py` (construct/start/stop the
  engine, subscribe to the stream, expose tier/assess/report + status +
  signal_health); `dns_interceptor.py` (opt-in `_apply_app_trust` escalation);
  `__main__.py` (`--intelligence-status` prints the trust summary).
- **Why:** implement the Zero-Trust philosophy as a real primitive — a
  per-application reputation that earns slowly, craters on misbehaviour, and
  makes the pipeline more restrictive toward apps with no earned trust.
- **Security impact:** positive; adds durable per-app reputation + opt-in
  hardening of already-suspicious requests from untrusted apps.
- **Performance impact:** ~2.6 µs/event on the writer thread (measured); zero on
  the DNS latency path unless enforcement is on, then ~0.64 µs per flagged query.
- **Compatibility impact:** none by default (additive + opt-in + `IF NOT EXISTS`).
- **Privacy impact:** zero new data collected, nothing new leaves the machine;
  RAM-only under zero-log.
- **Risks:** name-based identity is spoofable (documented; hash identity is the
  roadmap). Enforcement can only ever escalate *flagged* → *blocked*, never touch
  *allowed*, and is default-off.
- **Tests added:** `tests/test_app_trust.py` — 37 checks: identity normalization,
  zero-trust default, earn-slow diminishing returns, age-gate, lose-fast
  asymmetry (block > flag; one block drops a maxed app out of trusted),
  never-raises, persistence round-trip, live learning through the real
  `Store.subscribe` fan-out, opt-in enforcement matrix (OFF no-op; ON escalates
  untrusted+flagged only; never touches allowed; trusted/no-intel no-op), and
  zero-log RAM mode. Full suite: 33 passed, 0 failed, 2 skipped.
- **Rollback plan:** delete `app_trust.py` + its test + the benchmark, and revert
  the four edits (config block, facade wiring, interceptor helper + call site,
  `__main__` status line). Nothing else imports the engine; the `app_trust` table
  is simply left unused. Clean `git revert`.

## Consequences

Valkyrie now has a shared, persisted notion of *how much it trusts each
application*, earned through sustained clean behaviour and lost sharply on
misbehaviour, that any current or future component can consult. The DNS pipeline
is the first consumer (opt-in). Natural follow-ups: hash/path-based identity
(reusing the plugin trust gate's SHA-256 approach) to defeat name spoofing;
feeding process/network telemetry (ADR-0012/0014) into the same score so trust
reflects endpoint behaviour, not just DNS; and surfacing the per-app trust view
in the dashboard/EDR console.
