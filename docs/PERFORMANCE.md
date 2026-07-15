# Valkyrie performance report

Deployment performance is measured on the Windows build agent by
`packaging/benchmark.ps1`, which installs the product, measures, and uninstalls.
Numbers are produced per build and uploaded as the `reports` CI artifact
(`packaging/reports/benchmark.{json,md}`) — they cannot be produced off Windows,
so this document defines the methodology and holds the latest results.

## Metrics & method

| Metric | How it is measured |
|--------|--------------------|
| Installer size | `Get-Item ValkyrieSetup.exe` length |
| Installed size | recursive sum of `C:\Program Files\Valkyrie` |
| Install time | stopwatch around silent `ValkyrieSetup.exe /VERYSILENT` |
| Service startup | stopwatch from `sc start` to SCM state `RUNNING` |
| Service RSS (RAM) | `WorkingSet64` of `ValkyrieService` 2 s after start |
| Service CPU | process `CPU` seconds in the first ~2 s |
| CLI cold start | median of 5 × `ValkyrieCLI.exe version` (frozen, Python-free) |

Idle resource usage and boot impact are steady-state properties of the engine
(unchanged by the deployment layer); the service RSS/CPU above is the deployment
overhead added on top of the existing engine.

## Targets

These are engineering targets for the *deployment layer*, framed against
commercial endpoint agents:

| Metric | Target |
|--------|--------|
| Installer size | ≤ ~80 MB (single self-contained download) |
| Install time | ≤ ~30 s on a clean machine |
| Service startup | ≤ ~5 s to `RUNNING` (well within the SCM 30 s window) |
| Service RSS | modest for a frozen-Python service; report and track trend |
| CLI cold start | ≈ interpreter start (one-dir has no per-launch unpack) |

## Latest results

_Populated from the CI `reports` artifact of the most recent successful Windows
build. Until the first green build lands, this table is intentionally empty
rather than filled with invented numbers._

| Metric | Value | Build |
|--------|-------|-------|
| Installer size | _pending_ | — |
| Installed size | _pending_ | — |
| Install time | _pending_ | — |
| Service startup | _pending_ | — |
| Service RSS | _pending_ | — |
| CLI cold start | _pending_ | — |

## Notes on packaging choices that affect these numbers

- **One-dir over one-file** (ADR-0002) trades a slightly larger on-disk install
  for a much faster cold start — a one-file build re-unpacks to `%TEMP%` on every
  launch, which would inflate CLI cold start and service startup.
- **Shared runtime via `MERGE()`** keeps installed size down: one CPython for all
  four executables instead of four copies.
- A future **Nuitka** build of the hottest binary (`ValkyrieCLI.exe`) is tracked
  in ADR-0002; its cold-start/size comparison will be appended here to decide
  whether the extra build cost is justified.
