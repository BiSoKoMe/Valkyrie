"""Tests for operator RBAC + audit trail (valkyrie/fleet/auth.py + server).

Covers:
  - role hierarchy + org scoping (Operator.can);
  - registry: token issued once, stored only as a hash, authenticate round-trip;
  - audit log records + returns entries newest-first;
  - HTTP RBAC enforcement (viewer can't push, operator scoped to its org can,
    operator can't act outside its org, admin-token bypass still works);
  - audit entries are written for privileged actions.

Usage: python tests/test_rbac.py
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  + [PASS]  {label}")
    else:
        FAIL += 1
        print(f"  X [FAIL]  {label}" + (f"  ({detail})" if detail else ""))


def _raises(fn):
    try:
        fn()
        return False
    except Exception:
        return True


print("Valkyrie RBAC + audit test")
print("=" * 50)

from valkyrie.fleet.store import FleetStore
from valkyrie.fleet.auth import (
    OperatorRegistry, AuditLog, Operator, VIEWER, OPERATOR, ADMIN,
)
from valkyrie.fleet.protocol import hash_token

# ── Role hierarchy + org scope (pure) ────────────────────────────────────────
print("\n-- Role hierarchy + org scope ------------------------")
viewer = Operator("v", VIEWER, [])
op_acme = Operator("o", OPERATOR, ["acme"])
admin = Operator("a", ADMIN, [])
check("viewer cannot push (needs operator)", not viewer.can(OPERATOR))
check("viewer can read", viewer.can(VIEWER))
check("operator can push in its org", op_acme.can(OPERATOR, "acme"))
check("operator cannot push in another org", not op_acme.can(OPERATOR, "globex"))
check("admin can push in any org", admin.can(OPERATOR, "anything"))
check("admin can manage operators", admin.can(ADMIN))
check("operator cannot manage operators", not op_acme.can(ADMIN))

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    store = FleetStore(Path(tmp) / "f.db")
    reg = OperatorRegistry(store)
    audit = AuditLog(store)

    # ── Registry ─────────────────────────────────────────────────────────
    print("\n-- Operator registry ---------------------------------")
    tok = reg.add_operator("alice", OPERATOR, ["acme"])
    check("add_operator returns a token", bool(tok) and len(tok) >= 32)
    row = store.operator_by_hash(hash_token(tok))
    check("registry stores token HASH only (not raw)",
          row is not None and "token_hash" not in dict(row))
    op = reg.authenticate(tok)
    check("authenticate resolves the operator", op is not None and op.name == "alice")
    check("resolved operator has role + org scope",
          op.role == OPERATOR and op.orgs == ["acme"])
    check("bad token authenticates to None", reg.authenticate("nope") is None)
    check("unknown role rejected at creation",
          _raises(lambda: reg.add_operator("bad", "superuser")))

    # ── Audit ────────────────────────────────────────────────────────────
    print("\n-- Audit log -----------------------------------------")
    audit.record("alice", "set_policy", org="acme", detail="version=1")
    audit.record("admin-token", "create_operator", target="bob")
    entries = audit.recent()
    check("audit returns entries newest-first",
          entries and entries[0]["action"] == "create_operator")
    check("audit captures actor + org", entries[-1]["actor"] == "alice" and entries[-1]["org"] == "acme")

    store.close()

# ── HTTP RBAC enforcement ────────────────────────────────────────────────────
print("\n-- HTTP RBAC enforcement -----------------------------")
try:
    from fastapi.testclient import TestClient
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from valkyrie.fleet.controller import FleetController
    from valkyrie.fleet.server import create_fleet_app
    from valkyrie.fleet.policy import Policy, sign_policy
    from valkyrie.fleet.protocol import EnrollmentRequest

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw().hex()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        store = FleetStore(Path(tmp) / "f.db")
        reg = OperatorRegistry(store)
        audit = AuditLog(store)
        # two orgs so scope can be tested
        ctl = FleetController(store, enroll_token={"a": "acme", "g": "globex"},
                              policy_public_key_hex=pub)
        app = create_fleet_app(ctl, admin_token="ADMIN", operators=reg, audit=audit)
        client = TestClient(app)

        viewer_tok = reg.add_operator("val", VIEWER, [])
        acme_op_tok = reg.add_operator("acmeop", OPERATOR, ["acme"])

        def bundle(v):
            return sign_policy(Policy(version=v, block_domains=["x.example"]), priv).to_dict()

        def push(org, token, v):
            return client.post("/api/policy", json={"org": org, "bundle": bundle(v)},
                               headers={"Authorization": f"Bearer {token}"})

        check("no token -> 403", push("acme", "", 1).status_code == 403)
        check("viewer cannot push -> 403", push("acme", viewer_tok, 1).status_code == 403)
        check("operator can push in its org -> 200",
              push("acme", acme_op_tok, 2).status_code == 200)
        check("operator cannot push in another org -> 403",
              push("globex", acme_op_tok, 3).status_code == 403)
        check("admin-token bypass still works -> 200",
              push("globex", "ADMIN", 4).status_code == 200)

        # operator creation is admin-only
        r = client.post("/api/operators",
                        json={"name": "carol", "role": "operator", "orgs": ["acme"]},
                        headers={"Authorization": f"Bearer {acme_op_tok}"})
        check("operator cannot create operators -> 403", r.status_code == 403)
        r = client.post("/api/operators",
                        json={"name": "carol", "role": "operator", "orgs": ["acme"]},
                        headers={"Authorization": "Bearer ADMIN"})
        check("admin can create an operator -> 200 with token",
              r.status_code == 200 and r.json().get("token"))

        # audit trail recorded the pushes + creation, and is admin-gated
        r = client.get("/api/audit", headers={"Authorization": "Bearer ADMIN"})
        actions = [e["action"] for e in r.json()["audit"]]
        check("audit recorded a successful set_policy", "set_policy" in actions)
        check("audit recorded operator creation", "create_operator" in actions)
        r = client.get("/api/audit", headers={"Authorization": f"Bearer {viewer_tok}"})
        check("audit is not readable by a viewer -> 403", r.status_code == 403)

        store.close()
except ImportError as exc:
    print(f"  [-] SKIP HTTP RBAC — dependency unavailable: {exc}")

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
