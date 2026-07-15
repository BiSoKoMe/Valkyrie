# Architecture Decision Records — Deployment

This directory holds the ADRs that govern how Valkyrie is turned from a Python
source tree into a native Windows security product. They cover packaging and
distribution only; the existing security architecture (DNS interception,
firewall, behavioural/intelligence engines, fleet, etc.) is unchanged and is
documented under `docs/`.

An ADR captures one decision: the context, the options considered, the choice,
and its consequences. They are immutable once accepted — a later decision that
overturns one is a new ADR that supersedes it.

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-deployment-and-multiprocess-architecture.md) | Deployment & multi-process architecture | Accepted |
| [0002](0002-python-packaging-technology.md) | Python packaging technology (PyInstaller) | Accepted |
| [0003](0003-installer-technology.md) | Installer technology (Inno Setup) | Accepted |
| [0004](0004-filesystem-layout-and-data-relocation.md) | Filesystem layout & data relocation | Accepted |
| [0005](0005-update-mechanism.md) | Signed update mechanism | Accepted |
| [0006](0006-windows-integration-and-ci-build.md) | Windows integration & CI build/validation pipeline | Accepted |

The end-to-end plan that sequences the work these ADRs describe is in
[`../DEPLOYMENT_ROADMAP.md`](../DEPLOYMENT_ROADMAP.md). Operational how-tos:
[BUILD](../BUILD.md) · [INSTALLER](../INSTALLER.md) · [UPGRADE](../UPGRADE.md) ·
[ROLLBACK](../ROLLBACK.md) · [PERFORMANCE](../PERFORMANCE.md) ·
[INSTALL_GUIDE](../INSTALL_GUIDE.md).
