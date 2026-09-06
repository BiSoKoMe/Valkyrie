# Architecture Decision Records

An ADR captures one decision: the context, the options considered, the choice,
and its consequences. They are immutable once accepted — a later decision that
overturns one is a new ADR that supersedes it.

ADRs **0001–0016** cover the platform and security architecture (test/CI,
firewall bogon handling, dashboard defaults, ipset, event bus, DI, plugin trust,
Rust accelerator, telemetry, application-trust engine, and the single-app
`Valkyrie.exe` build). They are the files numbered `0001`–`0016` in this
directory.

ADRs **0017–0023** (below) cover the **native-Windows deployment** layer — how
the source tree becomes a `ValkyrieSetup.exe` with a multi-process
service/UI/CLI/updater split, and how the UI becomes a polished native desktop
application (ADR-0023). This layer is complementary to ADR-0016's
single-exe build: 0016 produces a lightweight all-in-one `Valkyrie.exe`, while
0017–0022 produce the full commercial installer around the same engine (see
ADR-0017 for how the two relate).

| ADR | Title | Status |
|-----|-------|--------|
| [0017](0017-deployment-and-multiprocess-architecture.md) | Deployment & multi-process architecture | Accepted |
| [0018](0018-python-packaging-technology.md) | Python packaging technology (PyInstaller) | Accepted |
| [0019](0019-installer-technology.md) | Installer technology (Inno Setup) | Accepted |
| [0020](0020-filesystem-layout-and-data-relocation.md) | Filesystem layout & data relocation | Accepted |
| [0021](0021-update-mechanism.md) | Signed update mechanism | Accepted |
| [0022](0022-windows-integration-and-ci-build.md) | Windows integration & CI build/validation pipeline | Accepted |
| [0023](0023-desktop-application-shell.md) | Desktop application shell (SPA in a native window) | Accepted |
| [0024](0024-bundled-chromium-ui-engine.md) | Bundle our own Chromium for the window (no WebView2) | Accepted |

ADRs **0025–0027** cover the **three-plane platform architecture** — the
split into Valkyrie (sensor & enforcement), NYX (adaptive/adversarial
intelligence) and Aegis (operations plane), the kernel-grade sensor strategy
that replaces the userland poller, and NYX's provable privacy boundary. They
are **Proposed**, not Accepted: no code has been written against them yet.
The plan that sequences them is
[`../PLATFORM_ARCHITECTURE.md`](../PLATFORM_ARCHITECTURE.md).

| ADR | Title | Status |
|-----|-------|--------|
| [0025](0025-three-plane-platform-architecture.md) | Three-plane platform architecture (Valkyrie · NYX · Aegis) | Proposed |
| [0026](0026-kernel-grade-sensor-strategy.md) | Kernel-grade sensor strategy (Rust, ETW/eBPF, no driver on day one) | Proposed |
| [0027](0027-nyx-adaptive-adversarial-intelligence.md) | NYX: adaptive & adversarial intelligence with a provable egress boundary | Proposed |

The end-to-end plan that sequences the deployment work (0017–0022) is in
[`../DEPLOYMENT_ROADMAP.md`](../DEPLOYMENT_ROADMAP.md). Operational how-tos:
[BUILD](../BUILD.md) · [INSTALLER](../INSTALLER.md) · [UPGRADE](../UPGRADE.md) ·
[ROLLBACK](../ROLLBACK.md) · [PERFORMANCE](../PERFORMANCE.md) ·
[INSTALL_GUIDE](../INSTALL_GUIDE.md).
