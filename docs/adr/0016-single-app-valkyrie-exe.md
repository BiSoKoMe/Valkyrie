# ADR 0016 — One app: a single Valkyrie.exe that runs the whole stack

- **Status:** Accepted (flag + entry point + build rename + tests)
- **Phase:** 4 (packaging / product coherence)
- **Date:** 2026-07-14

> **Update (same day) — launcher cleanup.** With the one-app entry in place, the
> redundant duplicate launchers were removed so the folder has a single obvious
> start path. Deleted: `start_all.bat`, `stop_all.bat` (thin wrappers around the
> `.ps1` engines), `valkyrie_start_all.bat` (MAC step + start), `launcher.bat`
> and its orphaned `valkyrie/web/launcher.html` file:// page (superseded by the
> dashboard's own System Control panel). **Kept** — the documented daily flow:
> `setup_task.ps1` (one-time), `start_valkyrie.bat` / `stop_valkyrie.bat`
> (double-click start/stop), and the `start_all.ps1` / `stop_all.ps1` engines the
> scheduled tasks actually run. The scheduled-task chain is unchanged; README and
> the build spec's bundled-assets list were updated to match.

## Context

Valkyrie is already packaged into a single PyInstaller executable
(`valkyrie.spec` → one file, EDR + dashboard + intelligence bundled). But two
things kept it from feeling like *one app*:

1. **The default experience was partial.** Running the exe (or `python -m
   valkyrie`) with no arguments brought up the core — DNS, firewall,
   intelligence + application-trust, EDR, DoH detector — but **not** the web
   dashboard and **not** endpoint telemetry (process + network collectors).
   Those needed `--web` and `--endpoint`. To get "everything", a user relied on a
   pile of launch scripts (`start_all.ps1`, `valkyrie_start_all.bat`,
   `launcher.bat`, the scheduled task) that pass the right flags.
2. **The binary was named `valkyrie.exe`** (lowercase), while the product and the
   request are "Valkyrie.exe".

The ask — *"merge all of them and make one app called Valkyrie.exe"* — is a
packaging/UX coherence problem: make the single executable, launched the simplest
possible way (a double-click), bring up the complete protection stack, with no
scripts and no flags to remember.

## Decision

### A single `--all` profile flag

Add `--all` (alias `--full`) to the CLI. It is the "one app, everything on"
switch: on top of the always-on core it enables the two high-value subsystems
that were otherwise opt-in — the **web dashboard** (`--web`) and **endpoint
telemetry** (`--endpoint`: process + network collectors). Expansion lives in a
small, pure, unit-tested helper `_apply_all_profile(args)` that:

- only ever **enables** subsystems — it never overrides an explicit `--no-*` the
  user also passed (`--all --no-firewall` still skips the firewall);
- gates endpoint telemetry on the EDR layer being present (`--all --no-edr`
  brings up the dashboard but not the collectors, which would have nothing to
  feed);
- is idempotent and side-effect-free beyond mutating `args`.

**Deliberately NOT enabled by `--all`:** the invasive / irreversible actions —
TLS interception (installs a CA, needs mitmproxy), MAC randomization (changes the
hardware address), Windows-telemetry killing (registry edits), forced no-leak
DNS, and the OS-level DNS redirect. A production security tool must never perform
those silently; they remain explicit flags an operator adds on top. This is the
same safety posture the rest of the codebase already takes (`--strict`, the
plaintext-bind guard, opt-in AI investigation).

### A bare launch of the exe = `--all`

`run_valkyrie.py` (the frozen entry point) gains a pure, tested
`_augment_argv(argv)`: when the exe is launched with **no arguments at all** (the
double-click case) it injects `--all`, so `Valkyrie.exe` "just works" as one
complete app and opens the dashboard. The moment any explicit argument is passed,
nothing is injected and the exe behaves exactly like `python -m valkyrie` with
those arguments — including early-exit commands like `--hunt list`. A defensive
belt-and-suspenders check in `main()` (`sys.frozen and len(sys.argv)==1`) sets
the same profile even if the app is frozen through a different entry point.

`python -m valkyrie` **from source** is intentionally left unchanged (bare run =
core only), so no existing script, test, or muscle-memory breaks; `--all` is
available to source users who want the full stack in one command.

### Rename the binary to `Valkyrie.exe`

`valkyrie.spec`'s `APP_NAME` default becomes `Valkyrie` (still overridable via
`$VALKYRIE_EXE_NAME`, which the CI test build uses for `valkyrie_test`). The
build scripts (`build_exe.bat`, `build_exe.ps1`) and their guidance are updated
to `Valkyrie.exe` and to describe the one-app behaviour.

### Architecture

No new runtime components. This is composition/entry-point wiring over the
existing subsystems — every engine `--all` turns on already exists and is
independently tested. The full stack runs in one process exactly as it does today
under `--web --endpoint`; `--all` is just the single, memorable way to ask for it.

### Threat model

- **No new attack surface by default.** `--all` enables only read-only
  observation (endpoint telemetry) and the dashboard, which already binds
  loopback-only by default and requires the control token off-loopback (ADR-0003,
  unchanged here). The invasive actions that *would* change the system's security
  posture stay opt-in.
- **Double-click convenience vs. exposure.** Because the dashboard is loopback by
  default, a bare `Valkyrie.exe` does not expose browsing history to the network.
  Nothing about `--all` widens the bind or weakens auth.

### Privacy analysis

Neutral-to-positive and no new exfiltration. Endpoint telemetry is fully local
(same SQLite DB, RAM-only under `--zero-log`); the dashboard is local. `--all`
does **not** enable the one feature that sends data off-box (opt-in AI
investigation) nor anything that installs a CA or intercepts TLS. The net effect
of the default experience is *more local visibility*, not more data leaving.

### Security analysis

Positive: users get the complete detection stack (including process/network
endpoint telemetry and the app-trust-aware EDR console) by default instead of a
partial one, closing the gap where someone ran the exe and unknowingly had no
dashboard and no endpoint sensors. Fail-safe: `_apply_all_profile` cannot enable
anything the user explicitly disabled, and the collectors no-op cleanly when
psutil is absent.

### Compatibility analysis

- `python -m valkyrie <args>` — unchanged for every existing invocation.
- `python -m valkyrie` (bare, from source) — unchanged (core only).
- `valkyrie.exe <args>` → `Valkyrie.exe <args>` — same behaviour, new filename.
- `Valkyrie.exe` (bare double-click) — now full stack instead of core+dashboard;
  strictly *more* enabled, nothing removed.
- The launch scripts still work (they pass explicit flags, which take precedence
  and bypass the injection). They are kept, not deleted, so documented flows and
  the scheduled-task setup keep working — removing them would be a breaking,
  non-reversible change.
- New SQLite/table behaviour: none. Build output name is overridable, so any
  tooling pinned to `valkyrie.exe` can set `$VALKYRIE_EXE_NAME=valkyrie`.

### Benchmarks

Not applicable — no runtime hot path changed. `_apply_all_profile` and
`_augment_argv` are O(1) startup-only functions. Startup cost is unchanged
relative to running `--web --endpoint` today.

## Change report

- **What changed:** `__main__.py` (`--all`/`--full` flag, `_apply_all_profile`
  helper, frozen bare-launch sets `args.all`, endpoint-telemetry status row);
  `run_valkyrie.py` (`_augment_argv` injects `--all` on bare launch);
  `valkyrie.spec` (`APP_NAME` default `Valkyrie`); `build_exe.bat`/`.ps1`
  (`Valkyrie.exe` + one-app guidance); `build-windows-exe.yml` (smoke-assert
  `--all` present in the frozen binary); README + `docs/BUILD_EXE.md`.
- **Why:** make the single executable, launched the simplest way, run the whole
  application — "one app called Valkyrie.exe."
- **Security impact:** positive (complete stack by default); no new surface, no
  silent invasive actions.
- **Performance impact:** none (startup-only O(1) wiring).
- **Compatibility impact:** additive; explicit invocations unchanged; only the
  bare-double-click default gains subsystems and the file is renamed (overridable).
- **Privacy impact:** neutral-to-positive; nothing new leaves the machine.
- **Risks:** low — a user who double-clicked expecting *only* the core now also
  gets the dashboard + local telemetry (both local, safe). Mitigated by docs and
  by leaving source `python -m valkyrie` untouched.
- **Tests added:** `tests/test_all_profile.py` — `_apply_all_profile` expansion
  matrix (all→web+endpoint, honours `--no-edr`/`--no-firewall`, idempotent, no-op
  without `--all`), `_augment_argv` (injects only on bare launch), and that the
  argparser actually accepts `--all`/`--full`. Full suite stays green.
- **Rollback plan:** revert the four edits (flag+helper, entry point, spec name,
  build scripts/CI) and delete the test. `$VALKYRIE_EXE_NAME=valkyrie` restores
  the old filename without a code change. Clean `git revert`.

## Consequences

There is now genuinely *one app*: build it (`build_exe.bat`) → `dist/Valkyrie.exe`
→ double-click → the full Valkyrie stack comes up in a single process and the
dashboard opens. Power users and the existing elevated launch scripts keep their
exact flag-level control. Natural follow-up: fold the several `start_*`/launcher
scripts down to thin wrappers around `Valkyrie.exe` (or a first-run helper that
offers to install the port-53 + OS-DNS-redirect scheduled task), which is the
remaining, genuinely OS-level part of "one click, fully protected."
