# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller ONEDIR build for the professional Valkyrie install.

Produces  dist/Valkyrie/  containing:
    Valkyrie.exe          — windowed desktop launcher (no console)
    ValkyrieService.exe   — Windows Service that runs the agent from boot
    _internal/            — shared Python runtime + bundled assets

The Inno Setup installer (installer/valkyrie.iss) copies dist/Valkyrie/* into
C:\\Program Files\\Valkyrie. Build both with one command:  build_installer.ps1

    pyinstaller --clean --noconfirm packaging/valkyrie_app.spec

NOTE: PyInstaller does not cross-compile — run this ON WINDOWS to get Windows
exes (the installer CI does exactly that).
"""

import os
from PyInstaller.utils.hooks import collect_submodules, collect_all

ROOT    = os.path.abspath(os.getcwd())
ICON    = os.path.join(ROOT, "packaging", "valkyrie.ico")
VERSION = os.path.join(ROOT, "packaging", "version_info.txt")

# ---------------------------------------------------------------------------
# Read-only assets the app loads by path at runtime (served via FileResponse).
# ---------------------------------------------------------------------------
datas = [
    ("valkyrie/web/dashboard.html",   "valkyrie/web"),
    ("valkyrie/web/edr.html",         "valkyrie/web"),
    ("valkyrie/web/launcher.html",    "valkyrie/web"),
    ("valkyrie/fleet/dashboard.html", "valkyrie/fleet"),
    ("valkyrie_rules.yaml",           "."),   # example; runtime copy lives in %PROGRAMDATA%
]
binaries = []

# ---------------------------------------------------------------------------
# Hidden imports — dynamically-loaded packages PyInstaller's static analysis
# misses (the #1 cause of "works from source, crashes as .exe").
# ---------------------------------------------------------------------------
hiddenimports = []
hiddenimports += collect_submodules("valkyrie")
for pkg in ("fastapi", "starlette", "anyio", "dns"):
    hiddenimports += collect_submodules(pkg)
hiddenimports += ["rich", "yaml", "psutil"]

# uvicorn + its WebSocket backend must be fully bundled or the live dashboard
# 404s on /ws (see ADR fixing the stale-dashboard bug).
for pkg in ("uvicorn", "websockets"):
    _d, _b, _h = collect_all(pkg)
    datas += _d; binaries += _b; hiddenimports += _h

# Optional extras — bundle only if present in the build environment.
for _opt in ("anthropic", "cryptography", "h11", "httptools", "click",
             "valkyrie_accel"):
    try:
        _d, _b, _h = collect_all(_opt)
        datas += _d; binaries += _b; hiddenimports += _h
    except Exception:
        pass

# pywin32 pieces the Windows service needs.
service_hidden = hiddenimports + [
    "win32timezone", "win32serviceutil", "win32service",
    "win32event", "servicemanager",
]

_common = dict(
    pathex=[ROOT], binaries=binaries, datas=datas, hookspath=[], hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "PyQt5", "PySide2", "numpy", "pandas"],
    noarchive=False,
)

app_a = Analysis(["run_app.py"], hiddenimports=hiddenimports, **_common)
svc_a = Analysis(["run_service.py"], hiddenimports=service_hidden, **_common)

app_pyz = PYZ(app_a.pure)
svc_pyz = PYZ(svc_a.pure)

app_exe = EXE(
    app_pyz, app_a.scripts, [], exclude_binaries=True,
    name="Valkyrie", debug=False, bootloader_ignore_signals=False, strip=False,
    upx=False, console=False,            # windowed — no console window
    icon=ICON, version=VERSION,
    disable_windowed_traceback=False, argv_emulation=False, target_arch=None,
    codesign_identity=None, entitlements_file=None,
)

svc_exe = EXE(
    svc_pyz, svc_a.scripts, [], exclude_binaries=True,
    name="ValkyrieService", debug=False, bootloader_ignore_signals=False,
    strip=False, upx=False, console=True,   # service host — SCM/console protocol
    icon=ICON, version=VERSION,
)

coll = COLLECT(
    app_exe, app_a.binaries, app_a.datas,
    svc_exe, svc_a.binaries, svc_a.datas,
    strip=False, upx=False, upx_exclude=[], name="Valkyrie",
)
