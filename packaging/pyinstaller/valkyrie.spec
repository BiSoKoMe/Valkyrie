# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build for the four Valkyrie executables (PyInstaller 6.x API).

Produces a single one-dir distribution whose top level matches the installed
layout — four executables sharing one Python runtime (the ``_internal`` collect
tree) plus bundled resources:

    dist/Valkyrie/
      ValkyrieService.exe
      Valkyrie.exe
      ValkyrieCLI.exe
      ValkyrieUpdater.exe
      _internal/            <- shared CPython runtime + libs (the "runtime\")
      valkyrie/web/...       <- bundled dashboards / resources

Build (on Windows, from the repo root):

    pip install -e ".[service,ui,win,package]"
    pyinstaller packaging/pyinstaller/valkyrie.spec --noconfirm

MERGE() makes the four executables share one dependency analysis, so they
reference a single runtime instead of each shipping its own CPython. One-dir is
chosen over one-file for fast cold start, per-file Authenticode signing, and
delta-friendly updates (ADR-0018).

Notes for PyInstaller 6.x: bytecode ``cipher`` was removed, and PYZ/COLLECT no
longer take ``zipped_data``/``zipfiles``/``cipher`` — this spec uses the modern
minimal signatures.
"""

import os

from PyInstaller.utils.hooks import collect_all, collect_submodules

REPO_ROOT = os.path.abspath(os.getcwd())
PKG = os.path.join(REPO_ROOT, "valkyrie")
HERE = os.path.join(REPO_ROOT, "packaging", "pyinstaller")
ASSETS = os.path.join(REPO_ROOT, "packaging", "assets")

_icon = os.path.join(ASSETS, "valkyrie.ico")
ICON = _icon if os.path.exists(_icon) else None
_verinfo = os.path.join(ASSETS, "version_info.txt")
VERSION_FILE = _verinfo if os.path.exists(_verinfo) else None

# Read-only resources bundled into the build (served/loaded at runtime).
_candidate_datas = [
    (os.path.join(PKG, "web", "dashboard.html"), "valkyrie/web"),
    (os.path.join(PKG, "web", "launcher.html"), "valkyrie/web"),
    (os.path.join(PKG, "fleet", "dashboard.html"), "valkyrie/fleet"),
    (os.path.join(REPO_ROOT, "valkyrie_rules.yaml"), "."),
    (os.path.join(REPO_ROOT, "blocklists"), "blocklists"),
]

# The native desktop UI is a directory of static files (HTML/CSS/JS). Ship every
# file under valkyrie/web/app so Valkyrie.exe can render it from disk and the
# engine can serve it at /app for the browser fallback. Enumerated (not a single
# directory entry) so PyInstaller preserves the exact layout the loader expects.
_APP_SRC = os.path.join(PKG, "web", "app")
if os.path.isdir(_APP_SRC):
    for _name in os.listdir(_APP_SRC):
        _p = os.path.join(_APP_SRC, _name)
        if os.path.isfile(_p):
            _candidate_datas.append((_p, "valkyrie/web/app"))

DATAS = [(src, dst) for (src, dst) in _candidate_datas if os.path.exists(src)]

# Dynamically-imported modules PyInstaller cannot see by static analysis.
# ``webview`` (pywebview) is the native window host for Valkyrie; its platform
# backends (Edge WebView2 via winforms) are imported dynamically, so collect the
# whole package. It is optional — the UI degrades to the browser without it — so
# a missing package must not fail the freeze.
HIDDEN = []
for pkg in ("uvicorn", "fastapi", "starlette", "dns", "pystray", "PIL", "webview"):
    try:
        HIDDEN += collect_submodules(pkg)
    except Exception:
        pass
HIDDEN += [
    "win32timezone", "win32serviceutil", "win32service",
    "win32event", "servicemanager", "win32evtlog", "win32evtlogutil",
]

# The native window will NOT start from a partial pywebview install:
# collect_submodules only gathers .py modules, but pywebview ships JS assets and
# its Windows backend needs pythonnet's native runtime (Python.Runtime.dll, the
# CLR loader). collect_all pulls the data files AND binaries too. Without this
# the frozen Valkyrie imports webview but fails to create a window — the exact
# failure that made the installed app fall back to a browser. Best-effort so the
# freeze still works on a box without these optional deps.
BINARIES = []
for pkg in ("webview", "pythonnet", "clr_loader", "proxy_tools"):
    try:
        d, b, h = collect_all(pkg)
        DATAS += d
        BINARIES += b
        HIDDEN += h
    except Exception:
        pass
# Explicit backend + CLR modules pywebview imports lazily on Windows.
HIDDEN += ["clr", "webview.platforms.winforms", "webview.platforms.edgechromium"]

EXCLUDES = ["tkinter", "pytest", "_pytest"]


def _analysis(entry):
    return Analysis(
        [os.path.join(HERE, entry)],
        pathex=[REPO_ROOT],
        binaries=BINARIES,
        datas=DATAS,
        hiddenimports=HIDDEN,
        hookspath=[],
        runtime_hooks=[],
        excludes=EXCLUDES,
        noarchive=False,
    )


a_service = _analysis("entry_service.py")
a_ui = _analysis("entry_ui.py")
a_cli = _analysis("entry_cli.py")
a_updater = _analysis("entry_updater.py")

# Share one dependency analysis across the four executables (multipackage).
MERGE(
    (a_service, "entry_service", "ValkyrieService"),
    (a_ui, "entry_ui", "Valkyrie"),
    (a_cli, "entry_cli", "ValkyrieCLI"),
    (a_updater, "entry_updater", "ValkyrieUpdater"),
)

pyz_service = PYZ(a_service.pure)
pyz_ui = PYZ(a_ui.pure)
pyz_cli = PYZ(a_cli.pure)
pyz_updater = PYZ(a_updater.pure)

exe_service = EXE(
    pyz_service, a_service.scripts, [], exclude_binaries=True,
    name="ValkyrieService", console=True, icon=ICON, version=VERSION_FILE,
)
exe_ui = EXE(
    pyz_ui, a_ui.scripts, [], exclude_binaries=True,
    name="Valkyrie", console=False, icon=ICON, version=VERSION_FILE,  # windowed (flagship app)
)
exe_cli = EXE(
    pyz_cli, a_cli.scripts, [], exclude_binaries=True,
    name="ValkyrieCLI", console=True, icon=ICON, version=VERSION_FILE,
)
exe_updater = EXE(
    pyz_updater, a_updater.scripts, [], exclude_binaries=True,
    name="ValkyrieUpdater", console=True, icon=ICON, version=VERSION_FILE,
)

coll = COLLECT(
    exe_service, a_service.binaries, a_service.datas,
    exe_ui, a_ui.binaries, a_ui.datas,
    exe_cli, a_cli.binaries, a_cli.datas,
    exe_updater, a_updater.binaries, a_updater.datas,
    strip=False, upx=False, name="Valkyrie",
)
