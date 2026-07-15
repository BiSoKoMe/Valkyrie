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

Measured by `packaging/benchmark.ps1` on the first fully-green Windows build
(`windows-latest`, Python 3.11.9, run #2, commit `e73ee93`). Every number is
comfortably inside its target.

| Metric | Value | Target | Verdict |
|--------|-------|--------|---------|
| Installer size | **48.87 MB** | ≤ ~80 MB | ✅ |
| Installed size | 88.83 MB | — | (shared runtime, four exes) |
| Install time | **3 s** | ≤ ~30 s | ✅ |
| Service startup | **0.6 s** | ≤ ~5 s | ✅ (vs. 30 s SCM window) |
| Service RSS (RAM) | **25.6 MB** | modest | ✅ |
| Service CPU (first 2 s) | 0.08 s | — | negligible |
| CLI cold start (median/5) | **88 ms** | ≈ interpreter start | ✅ (one-dir, no unpack) |

The 48.87 MB single-file installer is far smaller than a typical commercial
endpoint agent, the sub-second service start beats the SCM's 30 s timeout with
huge margin, and the 88 ms CLI cold start confirms the one-dir packaging choice
(no per-launch `%TEMP%` unpack). Numbers refresh on every green build via the
`reports` artifact.

## Notes on packaging choices that affect these numbers

- **One-dir over one-file** (ADR-0002) trades a slightly larger on-disk install
  for a much faster cold start — a one-file build re-unpacks to `%TEMP%` on every
  launch, which would inflate CLI cold start and service startup.
- **Shared runtime via `MERGE()`** keeps installed size down: one CPython for all
  four executables instead of four copies.
- A future **Nuitka** build of the hottest binary (`ValkyrieCLI.exe`) is tracked
  in ADR-0002; its cold-start/size comparison will be appended here to decide
  whether the extra build cost is justified.
