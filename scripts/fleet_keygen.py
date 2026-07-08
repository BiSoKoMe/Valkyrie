"""Generate the fleet policy signing keypair (Ed25519).

The PRIVATE key stays with the operator and is used to sign policies
(scripts/fleet_push_policy.py). The PUBLIC key is pinned on the control-plane
server and on every agent so they only ever apply policies you signed.

Usage:
    python scripts/fleet_keygen.py [--out fleet_policy_key.pem]

Prints the public key hex to put in:
    VALKYRIE_FLEET_POLICY_PUBKEY   (server: to accept set_policy; agent: to apply)

Never commit or share the private key file.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="fleet_policy_key.pem",
                    help="Path to write the PRIVATE key (default: fleet_policy_key.pem)")
    args = ap.parse_args()

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        print("ERROR: install cryptography first (pip install cryptography)")
        return 1

    out = Path(args.out)
    if out.exists():
        print(f"Refusing to overwrite existing key: {out}")
        return 1

    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    out.write_bytes(pem)
    try:
        import os
        os.chmod(out, 0o600)   # POSIX; no-op on Windows
    except OSError:
        pass

    pub_hex = priv.public_key().public_bytes_raw().hex()
    print(f"Private key written to: {out}  (keep secret, do NOT commit)")
    print()
    print("Public key (pin this on the server AND every agent):")
    print(f"  VALKYRIE_FLEET_POLICY_PUBKEY={pub_hex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
