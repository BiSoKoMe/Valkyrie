#!/usr/bin/env python3
"""Packaging configuration consistency (ADR-0016 / ADR-0017).

The Windows installer is built on a Windows runner, but its *configuration* can
be validated anywhere. This guards against the failure modes that would silently
break the installer: a version bumped in one place but not another, a renamed
entry point, a missing icon, or an installer script that references files that no
longer exist.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def main() -> int:
    from valkyrie import __version__

    print("\n=== packaging configuration ===\n")

    print("[1] Entry points exist and import")
    for name in ("run_app.py", "run_service.py", "run_valkyrie.py"):
        _check(f"{name} present", (ROOT / name).is_file())
    import run_app, run_service  # noqa: F401
    _check("run_app / run_service import", True)

    print("\n[2] Version metadata matches __init__.__version__")
    vt = (ROOT / "packaging" / "version_info.txt").read_text(encoding="utf-8")
    m = re.search(r"filevers=\((\d+),\s*(\d+),\s*(\d+)", vt)
    _check("version_info.txt has filevers", m is not None)
    if m:
        ver = ".".join(m.groups())
        _check(f"filevers {ver} == __version__ {__version__}", ver == __version__)
    _check("ProductName is Valkyrie", "'ProductName', 'Valkyrie'" in vt)
    _check("CompanyName present", "CompanyName" in vt)

    print("\n[3] Icon is a valid multi-resolution .ico")
    ico = ROOT / "packaging" / "valkyrie.ico"
    _check("valkyrie.ico present", ico.is_file())
    try:
        from PIL import Image
        im = Image.open(ico)
        sizes = im.info.get("sizes", {im.size})
        _check("icon includes 256px", (256, 256) in set(sizes))
    except ImportError:
        print("      (Pillow absent — skipping icon pixel check)")

    print("\n[4] PyInstaller spec is valid and references the entry points")
    spec = (ROOT / "packaging" / "valkyrie_app.spec").read_text(encoding="utf-8")
    import py_compile, tempfile
    try:
        py_compile.compile(str(ROOT / "packaging" / "valkyrie_app.spec"),
                           doraise=True, cfile=tempfile.mktemp())
        _check("spec compiles as Python", True)
    except py_compile.PyCompileError:
        _check("spec compiles as Python", False)
    _check("spec builds Valkyrie.exe (windowed)",
           'name="Valkyrie"' in spec and "console=False" in spec)
    _check("spec builds ValkyrieService.exe",
           'name="ValkyrieService"' in spec)
    _check("spec references both entry scripts",
           '"run_app.py"' in spec and '"run_service.py"' in spec)
    _check("spec bundles websockets (live /ws)", "websockets" in spec)

    print("\n[5] Inno Setup script is internally consistent")
    iss = (ROOT / "installer" / "valkyrie.iss").read_text(encoding="utf-8")
    _check("installs to Program Files", "{autopf}" in iss)
    _check("requires admin", "PrivilegesRequired=admin" in iss)
    _check("output is ValkyrieSetup", "OutputBaseFilename=ValkyrieSetup" in iss)
    _check("has a stable AppId", re.search(r"AppId=\{\{[0-9A-Fa-f-]+\}", iss) is not None)
    _check("creates ProgramData tree", "{commonappdata}\\{#AppName}\\data" in iss)
    _check("registers the service", "install" in iss and "{#ServiceExe}" in iss)
    _check("uninstall removes the service", "[UninstallRun]" in iss and "remove" in iss)
    _check("references the app icon", "valkyrie.ico" in iss)
    for referenced in ("packaging\\valkyrie.ico",):
        _check(f"referenced file exists: {referenced}",
               (ROOT / referenced.replace("\\", "/")).exists())

    print("\n[6] One-command build + CI exist")
    bp = (ROOT / "build_installer.ps1").read_text(encoding="utf-8")
    _check("build_installer.ps1 present", (ROOT / "build_installer.ps1").is_file())
    _check("build runs the spec", "valkyrie_app.spec" in bp)
    _check("build runs Inno Setup", "valkyrie.iss" in bp)
    _check("build has signing hook (future)", "SignCmd" in bp)
    _check("installer CI workflow present",
           (ROOT / ".github" / "workflows" / "build-installer.yml").is_file())

    print("\n" + "=" * 52)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
