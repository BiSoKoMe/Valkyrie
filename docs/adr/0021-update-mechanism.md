# ADR-0021 — Signed update mechanism

- **Status:** Accepted
- **Date:** 2026-07-14

## Context

An update channel is the single most dangerous feature in security software: an
attacker who can push you an "update" owns every device that trusts the channel.
Valkyrie already has the security-critical half — `valkyrie/updater.py`
Ed25519-verifies a signed manifest and fails closed with no key — but it does
not *apply* anything. We need a full pipeline (discover → verify → download →
stage → swap → rollback) that is crash-safe and reversible, run by a process
that is independent of the service so an update can replace the service's own
binaries.

## Decision

Ship `ValkyrieUpdater.exe` (`valkyrie/apps/updater_app.py`) as the standalone
updater, built on the existing verification core. Pipeline:

1. **Discover** — fetch `{manifest, signature_hex}` for the channel over HTTPS.
2. **Verify** — `verify_manifest()` (Ed25519, existing, tested). **Fail closed:**
   no key, bad signature, or unreachable/malformed channel → refuse. A broken
   channel is treated exactly like an untrusted one.
3. **Compare** — apply only a strict version increase (`is_newer`), unless an
   operator explicitly allows a downgrade.
4. **Download + integrity** — fetch the artifact; `verify_artifact()` checks its
   SHA-256 against the signed manifest before a single byte is trusted.
5. **Stage** — unpack into a fresh, per-version `versions\<v>.staging\` dir
   (idempotent: a prior failed attempt is cleared first).
6. **Promote** — atomically flip a `current` pointer (directory symlink/junction
   where the OS allows, else a portable pointer file) to the new version,
   retaining the previous version directory.
7. **Health-check + rollback** — if post-swap checks fail, `rollback()` restores
   the retained previous version. Retaining N−1 makes every update reversible.

The apply step runs **with the service stopped and elevated** — it is
deliberately gated behind `ValkyrieUpdater.exe --apply` (Administrator), never
performed inline from an unelevated `valkyrie update` call, because it replaces
live binaries.

## Why independent of the service

The updater must be able to replace `ValkyrieService.exe` itself. A component
cannot reliably overwrite its own running image on Windows, so the swap is done
by a separate process while the service is stopped, then the service is
restarted (SCM auto-recovery also covers a crash mid-restart).

## Delta / bandwidth

One-dir builds (ADR-0018) make deltas natural: only changed files in the version
tree need downloading. The manifest format is per-artifact today; a follow-up
manifest revision can carry a per-file hash list to enable true delta fetch. The
staging/promote/rollback bookkeeping is already file-granular.

## Offline / enterprise

Because verification is decoupled from transport, an **offline installer** (a
signed full `.zip` + manifest applied from local disk) uses the identical
verify → stage → promote → rollback path with no network. This is the
enterprise/air-gapped story and needs no separate code path.

## Options considered

| Option | Verdict |
|--------|---------|
| MSIX auto-update | Rejected with MSIX itself (ADR-0019) — sandbox unfit for the service/driver |
| In-service self-update | Rejected — a process replacing its own running binary is unreliable; also couples update failures to protection uptime |
| Unsigned "download newest and run" | Rejected outright — this is the exact channel-compromise threat; the whole design exists to prevent it |
| **Standalone signed updater with staged atomic swap + rollback (chosen)** | Crash-safe, reversible, offline-capable, reuses the tested verification core | Chosen |

## Consequences

- **Positive:** compromise-resistant (fail-closed Ed25519), crash-safe (atomic
  promote), reversible (retained N−1), and offline-capable with one code path.
- **Negative:** the release signer must hold the Ed25519 private key offline and
  set `RELEASE_PUBLIC_KEY_HEX` at release time; the shipped default empty key
  makes an unconfigured build refuse *all* updates (safe, but the release
  pipeline must inject the real key). Update channels are unset by default so a
  self-hosted/from-source build is inert rather than pointing at a placeholder
  server.

## Validation

- `tests/test_updater.py` — signature/hash/version verification (existing).
- `tests/deploy/test_updater_app.py` — inert-without-channel behaviour and the
  stage → promote → rollback filesystem guarantees (incl. idempotent staging and
  "nothing to roll back to").
