# ADR-0017 — Deployment & multi-process architecture

- **Status:** Accepted
- **Date:** 2026-07-14
- **Supersedes:** the single-process `python -m valkyrie` + `.bat`/NSSM deployment
- **Relates to:** [ADR-0016](0016-single-app-valkyrie-exe.md) (single-app `Valkyrie.exe`)

## Relationship to ADR-0016

ADR-0016 introduced a single `Valkyrie.exe` that runs the whole stack in one
process — a lightweight, all-in-one build ideal for quick/portable use and for
developers. This ADR does **not** replace it; it adds the **commercial-installer**
deployment on top of the same engine: a multi-process service/UI/CLI/updater
split (below) packaged as `ValkyrieSetup.exe`. Both build paths coexist and are
each produced by exactly one CI workflow (0016 → `build-windows-exe.yml`;
0017–0022 → `windows-build.yml`). Choose the single exe when you want one file
that just runs; choose the installer when you want a boot-start Windows service
with a tray app, updater, and clean install/uninstall.

## Context

Today Valkyrie ships as a source checkout. A single `python -m valkyrie` process
runs *everything* — DNS interceptor, firewall, behavioural and intelligence
engines, scanner, fleet agent, telemetry killer, **and** the FastAPI web
dashboard — and the user is expected to install Python, `pip install`
dependencies, and drive `.bat`/`.ps1` scripts that wrap the process as an NSSM
service. The dashboard binds `0.0.0.0`.

Commercial endpoint products (Defender, CrowdStrike Falcon, SentinelOne) do not
look like this. They are multi-process: a privileged, always-on **service**
does the security work, and an unprivileged **desktop app** renders UI and talks
to the service over a local channel. This separation is not cosmetic — it is a
security boundary (the UI is user-facing attack surface and must not carry the
engine) and a reliability boundary (a UI crash must never take protection down).

We need to define the process model before packaging anything.

## Decision

Split the product into **four executables** around the engine that already
exists, without rewriting the engine:

| Executable | Wraps | Runs as | Contains engine? |
|------------|-------|---------|------------------|
| `ValkyrieService.exe` | `valkyrie.apps.service:main` | Windows service (SCM) | **Yes** — the only process that does |
| `ValkyrieUI.exe` | `valkyrie.apps.ui:main` | Per-user desktop (tray) | No |
| `ValkyrieCLI.exe` | `valkyrie.apps.cli:main` | On-demand console | No |
| `ValkyrieUpdater.exe` | `valkyrie.apps.updater_app:main` | On-demand / scheduled, elevated | No |

**The engine is hosted, not rewritten.** `ValkyrieService.exe` reuses the
existing orchestration in `valkyrie/__main__.py` verbatim by invoking it with
service-shaped arguments (`--no-ui --web --web-host 127.0.0.1`). The service is a
*host* around working code, satisfying the "do not rewrite working systems"
constraint.

**IPC = the existing loopback control API.** The service already exposes a
token-authenticated HTTP+JSON API for the dashboard (`valkyrie/web/server.py`).
The UI and CLI reuse that surface via a small stdlib client
(`valkyrie/ipc.py`). We deliberately did **not** invent a named-pipe/gRPC
protocol:

- the API already exists, is hardened (loopback peer check + per-machine control
  token + same-origin check), and is covered by tests;
- HTTP+JSON is language-agnostic, so a future native (non-Python) UI speaks it
  unchanged;
- it is trivially unit-testable (see `tests/deploy/test_ipc.py`).

The one change required: in the installed product the service binds the control
API to `127.0.0.1` (done in `apps/service.py`), never `0.0.0.0`.

### Options considered for IPC

| Option | Pros | Cons | Verdict |
|--------|------|------|---------|
| **Loopback HTTP+JSON (chosen)** | reuses existing hardened API; testable; language-agnostic | a listening loopback socket exists | token + loopback + origin gating already mitigates it |
| Named pipe (`\\.\pipe\...`) | no socket; native Windows ACLs | new protocol to build/harden/test; Python support is clunky; not reusable by web dashboard | rejected — cost with no reuse |
| gRPC / Protobuf | typed, streaming | heavy dependency in every frozen exe; overkill for status+control | rejected |
| Shared memory / files | simple reads | no request/response; racy for control actions | rejected |

## Consequences

**Positive**
- A UI crash cannot stop protection; the service is independent and SCM-restarted.
- The CLI and UI are small (no engine imports on their hot path).
- The security boundary is explicit and testable.
- Reuses, rather than replaces, the working engine and its API.

**Negative / risks**
- A loopback listener remains; mitigated by existing control-token + origin
  checks and the loopback bind.
- Argv-injection reuse of `__main__.main` is slightly indirect; covered by
  `tests/deploy/test_service_wiring.py` and revisited if the engine grows a
  proper embeddable `run(config)` entry point (a future ADR).

## Validation

- `tests/deploy/test_service_wiring.py` — headless/loopback argv, reversible
  injection, off-Windows control refusal.
- `tests/deploy/test_ipc.py` — reachability, JSON, token-gated control, denial.
- `tests/deploy/test_cli.py` — CLI behaviour against a down service.
