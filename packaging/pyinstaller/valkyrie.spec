# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build for the four Valkyrie executables.

Produces a single one-dir distribution whose top level matches the installed
layout — four signed executables sharing one Python ``runtime\`` (the
``_internal`` collect tree) plus bundled resources:

    dist/Valkyrie/
      ValkyrieService.exe
      ValkyrieUI.exe
      ValkyrieCLI.exe
      ValkyrieUpdater.exe
      _internal/            <- shared CPython runtime + libs (the "runtime\" dir)
      resources/            <- dashboards, default config, blocklists

Build (on Windows, in the repo root):

    pip install -e ".[service,ui,win,package]"
    pyinstaller packaging/pyinstaller/valkyrie.spec --noconfirm

Rationale for one-dir (see ADR-0002): faster cold start than one-file (no
per-launch unpack to %TEMP%), individually Authenticode-signable binaries, and
delta-friendly updates (the updater can replace changed files only).
"""

import os
from PyInstaller.utils.hooks import collect_submodules

REPO_ROOT = os.path.abspath(os.path.join(os.getcwd()))
PKG = os.path.join(REPO_ROOT, "valkyrie")
ICON = os.path.join(REPO_ROOT, "packaging", "assets", "valkyrie.ico")
ICON = ICON if os.path.exists(ICON) else None

# Resources bundled read-only into the build (served/loaded at runtime).
DATAS = [
    (os.path.join(PKG, "web", "dashboard.html"), "valkyrie/web"),
    (os.path.join(PKG, "web", "launcher.html"), "valkyrie/web"),
    (os.path.join(PKG, "fleet", "dashboard.html"), "valkyrie/fleet"),
    (os.path.join(REPO_ROOT, "valkyrie_rules.yaml"), "."),
    (os.path.join(REPO_ROOT, "blocklists"), "blocklists"),
]
DATAS = [(src, dst) for (src, dst) in DATAS if os.path.exists(src)]

# Dynamically-imported modules PyInstaller cannot see by static analysis.
HIDDEN = []
for pkg in ("uvicorn", "fastapi", "starlette", "dns", "pystray", "PIL"):
    try:
        HIDDEN += collect_submodules(pkg)
    except Exception:
        pass
HIDDEN += [
    "win32timezone", "win32serviceutil", "win32service",
    "win32event", "servicemanager",
]

BLOCK_CIPHER = None


def _analysis(entry):
    return Analysis(
        [os.path.join(REPO_ROOT, "packaging", "pyinstaller", entry)],
        pathex=[REPO_ROOT],
        binaries=[],
        datas=DATAS,
        hiddenimports=HIDDEN,
        hookspath=[],
        runtime_hooks=[],
        excludes=["tkinter", "pytest", "test"],
        cipher=BLOCK_CIPHER,
        noarchive=False,
    )


a_service = _analysis("entry_service.py")
a_ui = _analysis("entry_ui.py")
a_cli = _analysis("entry_cli.py")
a_updater = _analysis("entry_updater.py")

# Merge shares common dependency analysis so the four exes reference one runtime
# instead of each shipping its own copy of CPython + libraries.
MERGE(
    (a_service, "entry_service", "ValkyrieService"),
    (a_ui, "entry_ui", "ValkyrieUI"),
    (a_cli, "entry_cli", "ValkyrieCLI"),
    (a_updater, "entry_updater", "ValkyrieUpdater"),
)

pyz_service = PYZ(a_service.pure, a_service.zipped_data, cipher=BLOCK_CIPHER)
pyz_ui = PYZ(a_ui.pure, a_ui.zipped_data, cipher=BLOCK_CIPHER)
pyz_cli = PYZ(a_cli.pure, a_cli.zipped_data, cipher=BLOCK_CIPHER)
pyz_updater = PYZ(a_updater.pure, a_updater.zipped_data, cipher=BLOCK_CIPHER)

exe_service = EXE(
    pyz_service, a_service.scripts, [], exclude_binaries=True,
    name="ValkyrieService", console=True, icon=ICON,
    version=os.path.join(REPO_ROOT, "packaging", "assets", "version_info.txt")
    if os.path.exists(os.path.join(REPO_ROOT, "packaging", "assets", "version_info.txt")) else None,
)
exe_ui = EXE(
    pyz_ui, a_ui.scripts, [], exclude_binaries=True,
    name="ValkyrieUI", console=False, icon=ICON,  # windowed (no console)
)
exe_cli = EXE(
    pyz_cli, a_cli.scripts, [], exclude_binaries=True,
    name="ValkyrieCLI", console=True, icon=ICON,
)
exe_updater = EXE(
    pyz_updater, a_updater.scripts, [], exclude_binaries=True,
    name="ValkyrieUpdater", console=True, icon=ICON,
)

coll = COLLECT(
    exe_service, a_service.binaries, a_service.zipfiles, a_service.datas,
    exe_ui, a_ui.binaries, a_ui.zipfiles, a_ui.datas,
    exe_cli, a_cli.binaries, a_cli.zipfiles, a_cli.datas,
    exe_updater, a_updater.binaries, a_updater.zipfiles, a_updater.datas,
    strip=False, upx=False, name="Valkyrie",
)
