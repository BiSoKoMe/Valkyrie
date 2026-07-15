#!/usr/bin/env python3
"""Generate the branded build assets: valkyrie.ico and version_info.txt.

Run from the repo root:  python packaging/assets/make_assets.py

- valkyrie.ico     multi-size shield icon used by all four executables + installer
- version_info.txt PyInstaller VSVersionInfo resource so the exes carry proper
                   Windows file properties (Company, Product, Version, Description),
                   exactly like a commercial product.

The icon is generated (no external art asset needed) but committed so the build
is reproducible without Pillow on the build host. Re-run this script to refresh
either asset after a version bump.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent


def _version() -> str:
    sys.path.insert(0, str(REPO_ROOT))
    from valkyrie import __version__
    return __version__


def make_icon() -> Path:
    from PIL import Image, ImageDraw
    sizes = [16, 24, 32, 48, 64, 128, 256]
    base = 256
    img = Image.new("RGBA", (base, base), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = base // 8
    # shield outline
    shield = [
        (base // 2, m), (base - m, m * 2), (base - m, base // 2),
        (base // 2, base - m), (m, base // 2), (m, m * 2),
    ]
    d.polygon(shield, fill=(23, 92, 176, 255))
    # inner check/rune mark
    d.line([(base * 0.34, base * 0.52), (base * 0.46, base * 0.66),
            (base * 0.70, base * 0.36)], fill=(255, 255, 255, 255),
           width=int(base * 0.06), joint="curve")
    out = HERE / "valkyrie.ico"
    img.save(out, sizes=[(s, s) for s in sizes])
    return out


def make_version_info() -> Path:
    v = _version()
    parts = (v.split(".") + ["0", "0", "0", "0"])[:4]
    nums = ",".join(str(int("".join(c for c in p if c.isdigit()) or 0)) for p in parts)
    text = f"""# UTF-8
# PyInstaller version resource for the Valkyrie executables.
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=({nums}),
    prodvers=({nums}),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        u'040904B0',
        [StringStruct(u'CompanyName', u'Valkyrie'),
         StringStruct(u'FileDescription', u'Valkyrie endpoint security platform'),
         StringStruct(u'FileVersion', u'{v}'),
         StringStruct(u'InternalName', u'Valkyrie'),
         StringStruct(u'LegalCopyright', u'\\xa9 Valkyrie'),
         StringStruct(u'OriginalFilename', u'Valkyrie.exe'),
         StringStruct(u'ProductName', u'Valkyrie'),
         StringStruct(u'ProductVersion', u'{v}')])
    ]),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
"""
    out = HERE / "version_info.txt"
    out.write_text(text, encoding="utf-8")
    return out


def main() -> int:
    vi = make_version_info()
    print(f"wrote {vi}")
    try:
        ico = make_icon()
        print(f"wrote {ico}")
    except Exception as exc:
        print(f"icon generation skipped ({exc}); build uses no icon", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
