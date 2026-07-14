# ADR-0002 — Python packaging technology

- **Status:** Accepted
- **Date:** 2026-07-14

## Context

The user must download and run **one** file with no Python, pip, Git, or
terminal. That means the four executables from ADR-0001 must be self-contained
frozen binaries that embed CPython and every dependency (psutil, dnspython,
FastAPI/uvicorn, cryptography, pywin32, pystray/Pillow). The engine also loads
data files (dashboards, blocklists, default rules) that must travel with the
binary.

The candidates the task named — PyInstaller, Nuitka, PyOxidizer, embedded
CPython, a Rust launcher, and hybrids — differ mainly in maturity, build
complexity, startup cost, and how well they cope with the dynamic imports and
native extensions our dependency set uses.

## Decision

**Use PyInstaller in one-dir (`COLLECT`) mode**, producing all four executables
from a single build that share one Python runtime.

See `packaging/pyinstaller/valkyrie.spec`. The `MERGE()` of the four analyses
means the exes reference one `_internal/` runtime (the install layout's shared
`runtime\`) instead of each shipping a private CPython — materially smaller
install and a single runtime to sign and to patch.

One-dir over one-file, deliberately:

- **Startup**: one-file unpacks the whole bundle to `%TEMP%` on every launch —
  slow cold start and a measurable hit for a boot-start service. One-dir runs in
  place.
- **Signing**: each `.exe` and the runtime are individually Authenticode-signable
  (see ADR on security). One-file is a single opaque blob.
- **Updates**: the updater can replace only changed files (delta-friendly, see
  ADR-0005); a one-file build forces a full re-download every time.
- **AV friendliness**: a signed one-dir tree with normal PE files trips fewer
  heuristics than a self-extracting one-file stub, which matters doubly for
  *security* software.

## Options considered

| Tool | Maturity for our dep set | Build complexity | Startup | Anti-tamper / native | Verdict |
|------|--------------------------|------------------|---------|----------------------|---------|
| **PyInstaller (chosen)** | Excellent — handles pywin32, uvicorn, cryptography, Pillow via mature hooks | Low; spec is plain Python; runs in CI | Fast (one-dir) | Per-file signing; standard PE | **Chosen** |
| Nuitka | Good; true C compilation → best runtime speed, harder to reverse | Higher; needs a C toolchain (MSVC) in CI; longer builds; occasional hook gaps for heavy deps | Fast | Compiled → strongest tamper resistance | Strong future option; revisit once the four-exe pipeline is stable (see roadmap) |
| PyOxidizer | Interesting (in-memory imports) | High; less active; frequent friction with C-extension-heavy deps like cryptography/pywin32 | Fast | Rust-embedded | Rejected — maintenance/compat risk for our dep set |
| Embedded CPython (python-embed + our zipapp) | Total control | We reimplement what PyInstaller already does (dependency graph, extension collection) | Fast | Manual | Rejected — reinventing PyInstaller |
| Pure Rust launcher + bundled interpreter | Tiny native launcher | Doesn't solve packaging the Python payload; still need one of the above underneath | n/a | n/a | Rejected as *the* answer; a thin launcher can wrap the result later if desired |

## Benchmark plan (must be run on the Windows build host)

Freezing needs Windows, so numbers are produced by CI on the build agent, not in
this Linux dev container. `packaging/build.py --check` gates that the toolchain
is present; the release job records:

1. **Install size** — `dist/Valkyrie` tree size (target: well under a Falcon-class agent).
2. **Cold start** — time from `ValkyrieCLI.exe version` invocation to exit,
   median of 20 runs (one-dir should be ≈ interpreter start, not +unpack).
3. **Service RSS** — working set of `ValkyrieService.exe` at steady state.
4. **Comparison row** — the same three numbers for a Nuitka build of
   `ValkyrieCLI.exe`, to decide whether a later Nuitka migration is worth the
   build cost.

Results are appended to `docs/DEPLOYMENT_ROADMAP.md` §Benchmarks as they land.

## Consequences

- CI on a Windows agent runs `pyinstaller packaging/pyinstaller/valkyrie.spec`
  (wrapped by `packaging/build.py --freeze`).
- Dynamic imports are pinned via `hiddenimports` + `collect_submodules` in the
  spec; new dynamically-imported deps must be added there (a build-time failure
  makes this obvious).
- Migration path to Nuitka for the highest-value binaries stays open because the
  entry points (`packaging/pyinstaller/entry_*.py`) are tool-agnostic thin `main()`
  wrappers.
