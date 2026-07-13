# ADR 0018 — Application auto-update (verified, fail-closed, opt-in)

- **Status:** Accepted
- **Phase:** Packaging (professional Windows distribution)
- **Date:** 2026-07-13

## Context

A professional product updates itself, but for *security* software an update
channel is the single most dangerous feature — whoever can push an "update" owns
every device that trusts it. Valkyrie already had the hard, safe half in
`updater.py`: Ed25519 manifest verification, artifact hash checks, and a
`check_update` gate that deliberately refuses to download-and-run. What was
missing was the orchestration around it and a way for a user to invoke it.

## Decision

Add `valkyrie/app_updater.py` (`AppUpdater`) built on top of the verified core:

    fetch manifest + signature -> verify (updater.check_update) -> newer?
      -> download installer -> verify SHA-256 -> stage -> (opt-in) launch silently

Guarantees, inherited on purpose:
- **Fail-closed:** an invalid signature or a hash-mismatched artifact raises; an
  unverified manifest is never reported as an available update, and downgrades
  are refused by default.
- **Opt-in apply:** `run_once()` verifies and *stages* the signed installer by
  default; actually launching it (Windows, Inno silent switches, in-place upgrade
  via the stable AppId) requires an explicit `auto_apply=True`.
- **Injectable fetch** so the whole flow is unit-tested offline with real signing.

Wiring:
- `config.UPDATE_CHANNEL_URL` (empty by default → feature disabled) + the existing
  `updater.RELEASE_PUBLIC_KEY_HEX`; both overridable via env/config.
- `--check-update` CLI: checks + stages, never auto-applies. With no channel/key
  configured it says so and does nothing (the safe default).

## Change report

- **What changed:** new `valkyrie/app_updater.py`; `config.UPDATE_CHANNEL_URL`
  (+ settings override); `--check-update` early-exit in `__main__`.
- **Why:** complete the "installs, runs, **updates**, uninstalls" lifecycle with a
  channel that is safe by construction.
- **Security impact:** strongly positive — updates are cryptographically verified
  before anything runs; the channel is disabled until a real signing key is
  configured; apply is opt-in. This is the correct posture for a security tool.
- **Performance impact:** none (invoked on demand).
- **Compatibility impact:** none — additive. `updater.py` is unchanged; without a
  configured channel nothing happens.
- **Risks:** the `apply()` step (launching the installer) is Windows-only and
  cannot be exercised in the Linux sandbox; it is small and standard (Inno silent
  install), and the far riskier verify/stage path is fully tested. Real releases
  require generating the offline signing key and publishing signed manifests.
- **Tests added:** `tests/test_app_updater.py` — real Ed25519 signing drives
  verify → download → hash-check → stage; forged signature refused; tampered
  artifact refused; equal/older version reported as no-update. Full suite: 35
  passed, 0 failed, 2 skipped. `--check-update` verified to report the safe
  default when unconfigured.
- **Rollback plan:** delete `app_updater.py` + test, remove the config constant
  and the `--check-update` branch. Clean `git revert`.

## Consequences

Valkyrie now covers the full professional lifecycle — install (ADR-0016/0017),
run (windowed app + service), **update** (this ADR), and uninstall (installer) —
with the update path verified and fail-closed. Turning on real auto-updates is
now an operational step (create the signing key, publish a signed channel,
optionally enable `auto_apply`), not a code change.
