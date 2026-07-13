#!/usr/bin/env python3
"""Application auto-updater orchestration (ADR-0018).

Drives the full verify -> download -> hash-check -> stage flow with a REAL
Ed25519-signed manifest and an in-memory channel, and pins the fail-closed
guarantees: a bad signature or a hash-mismatched artifact is refused, and an
older/equal version is not reported as an update.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_FAILURES: list[str] = []


def _check(label: str, ok: bool) -> None:
    print(f"  [{'+' if ok else '!'}] {label}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        _FAILURES.append(label)


def main() -> int:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except Exception as exc:   # noqa: BLE001
        print(f"  [-] SKIP — cryptography unavailable: {exc}")
        return 0

    from valkyrie.app_updater import AppUpdater
    from valkyrie.updater import UpdateManifest, UpdateError

    print("\n=== application auto-updater ===\n")

    # A signing key (in real life the private half never ships).
    key = Ed25519PrivateKey.generate()
    pub_hex = key.public_key().public_bytes_raw().hex()

    installer_bytes = b"PRETEND-THIS-IS-ValkyrieSetup.exe-" + b"\x00" * 512
    good_sha = hashlib.sha256(installer_bytes).hexdigest()

    def make_channel(version, sha, sign_with=key, artifact=installer_bytes):
        manifest = UpdateManifest(version=version,
                                  url="https://example.test/ValkyrieSetup.exe",
                                  sha256=sha, notes="test build")
        sig = sign_with.sign(manifest.canonical_bytes())
        blobs = {
            "https://ch/manifest.json": json.dumps({
                "version": manifest.version, "url": manifest.url,
                "sha256": manifest.sha256, "notes": manifest.notes}).encode(),
            "https://ch/manifest.sig": sig,
            manifest.url: artifact,
        }
        def fetch(url):
            if url not in blobs:
                raise UpdateError(f"404 {url}")
            return blobs[url]
        return fetch

    with tempfile.TemporaryDirectory() as td:
        stage = Path(td)

        print("[1] A newer, correctly-signed release verifies and stages")
        up = AppUpdater("0.2.0", "https://ch", pub_hex, stage,
                        fetch=make_channel("0.3.0", good_sha))
        info = up.check()
        _check("check() reports the newer version", info and info["version"] == "0.3.0")
        staged = up.download(info)
        _check("installer staged to disk", staged.is_file())
        _check("staged bytes match", staged.read_bytes() == installer_bytes)
        st = up.run_once(auto_apply=False)
        _check("run_once stages, does NOT apply",
               st["update_available"] and st["applied"] is False)

        print("\n[2] Equal / older version -> no update")
        up2 = AppUpdater("0.3.0", "https://ch", pub_hex, stage,
                         fetch=make_channel("0.3.0", good_sha))
        _check("same version -> None", up2.check() is None)
        up3 = AppUpdater("0.4.0", "https://ch", pub_hex, stage,
                         fetch=make_channel("0.3.0", good_sha))
        _check("older candidate -> None", up3.check() is None)

        print("\n[3] Wrong signing key -> refused (fail closed)")
        attacker = Ed25519PrivateKey.generate()
        up4 = AppUpdater("0.2.0", "https://ch", pub_hex, stage,
                         fetch=make_channel("0.3.0", good_sha, sign_with=attacker))
        try:
            up4.check()
            _check("forged signature raises UpdateError", False)
        except UpdateError:
            _check("forged signature raises UpdateError", True)

        print("\n[4] Tampered artifact (hash mismatch) -> refused")
        # Manifest is validly signed for good_sha, but the served artifact differs.
        up5 = AppUpdater("0.2.0", "https://ch", pub_hex, stage,
                         fetch=make_channel("0.3.0", good_sha,
                                            artifact=b"TAMPERED-BYTES"))
        info5 = up5.check()   # manifest verifies fine...
        _check("manifest still verifies", info5 is not None)
        try:
            up5.download(info5)   # ...but the artifact hash won't match
            _check("hash-mismatched artifact raises UpdateError", False)
        except UpdateError:
            _check("hash-mismatched artifact raises UpdateError", True)

    print("\n" + "=" * 50)
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("All checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
