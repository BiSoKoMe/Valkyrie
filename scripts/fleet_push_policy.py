"""Sign and push a protection policy to the fleet control plane.

This is the operator's "issue protection to all clients" command: it builds a
policy (domains to block / allow), signs it with the fleet private key, and
POSTs it to the control-plane admin endpoint. Every online agent in the target
org then pulls it, verifies the signature, and applies it to its live blocklist.

Usage:
    python scripts/fleet_push_policy.py \
        --server http://control-plane:8091 \
        --admin-token "$VALKYRIE_FLEET_ADMIN_TOKEN" \
        --key fleet_policy_key.pem \
        --version 3 \
        --org acme \
        --block ads.example --block track.example \
        --allow intranet.acme

Version MUST increase each push — agents reject an equal/older version
(anti-rollback). Use a timestamp or an incrementing integer.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from valkyrie.fleet.policy import Policy, sign_policy


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True, help="Control-plane base URL")
    ap.add_argument("--admin-token", required=True, help="Operator admin token")
    ap.add_argument("--key", required=True, help="Path to the Ed25519 private key PEM")
    ap.add_argument("--version", type=int, required=True,
                    help="Monotonic policy version (must be higher than the last push)")
    ap.add_argument("--org", default="", help="Target org (default: single-tenant)")
    ap.add_argument("--block", action="append", default=[], help="Domain to block (repeatable)")
    ap.add_argument("--allow", action="append", default=[], help="Domain to allow (repeatable)")
    ap.add_argument("--notes", default="", help="Free-text note stored with the policy")
    args = ap.parse_args()

    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        print("ERROR: install cryptography first (pip install cryptography)")
        return 1

    key_path = Path(args.key)
    if not key_path.exists():
        print(f"ERROR: private key not found: {key_path}")
        return 1
    priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)

    policy = Policy(version=args.version, block_domains=args.block,
                    allow_domains=args.allow, notes=args.notes)
    signed = sign_policy(policy, priv)

    body = json.dumps({"org": args.org, "bundle": signed.to_dict()}).encode("utf-8")
    req = urllib.request.Request(
        args.server.rstrip("/") + "/api/policy", data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {args.admin_token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode("utf-8") or "{}")
        print(f"Policy v{args.version} pushed to org '{args.org or '(default)'}': {result}")
        print(f"  {len(args.block)} blocked, {len(args.allow)} allowed. "
              f"Agents will apply on their next heartbeat.")
        return 0
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("error", "")
        except Exception:
            pass
        print(f"ERROR: HTTP {exc.code}: {detail or exc.reason}")
        return 1
    except urllib.error.URLError as exc:
        print(f"ERROR: cannot reach control plane: {exc.reason}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
