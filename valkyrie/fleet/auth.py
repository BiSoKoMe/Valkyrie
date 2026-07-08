"""Operator RBAC + audit trail for the control plane.

Roles (ascending privilege):
  viewer    read-only — see fleet, alerts, history
  operator  viewer + push policy, queue response commands (within their orgs)
  admin     operator across ALL orgs + manage operators

An operator is scoped to a set of orgs (empty set = all orgs). Tokens are
stored only as sha256 hashes (a DB leak never yields a usable token), matching
the device-token model. Every privileged action is written to an append-only
audit log: who did what, to which target/org, when.

The legacy single admin_token still works as a super-admin bypass so existing
deployments keep functioning; operator accounts are an additive layer.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Optional

from .protocol import hash_token, new_device_token, tokens_equal

VIEWER = "viewer"
OPERATOR = "operator"
ADMIN = "admin"
_RANK = {VIEWER: 1, OPERATOR: 2, ADMIN: 3}


@dataclass
class Operator:
    name: str
    role: str
    orgs: list = field(default_factory=list)   # empty = all orgs

    def can(self, required_role: str, org: Optional[str] = None) -> bool:
        if _RANK.get(self.role, 0) < _RANK.get(required_role, 99):
            return False
        if self.role == ADMIN:
            return True
        # org scope (empty scope = all orgs)
        if org is not None and self.orgs and org not in self.orgs:
            return False
        return True


class OperatorRegistry:
    def __init__(self, store) -> None:
        self._store = store

    def add_operator(self, name: str, role: str, orgs: Optional[list] = None) -> str:
        if role not in _RANK:
            raise ValueError(f"unknown role: {role}")
        token = new_device_token()
        self._store.add_operator(name, hash_token(token), role, json.dumps(orgs or []))
        return token

    def authenticate(self, token: str) -> Optional[Operator]:
        if not token:
            return None
        row = self._store.operator_by_hash(hash_token(token))
        if not row:
            return None
        try:
            orgs = json.loads(row["orgs"])
        except (ValueError, TypeError):
            orgs = []
        return Operator(name=row["name"], role=row["role"], orgs=orgs)

    def remove_operator(self, name: str) -> bool:
        return self._store.remove_operator(name)


class AuditLog:
    def __init__(self, store) -> None:
        self._store = store

    def record(self, actor: str, action: str, target: str = "",
               org: str = "", detail: str = "") -> None:
        self._store.add_audit(time.time(), actor, action, target, org, detail)

    def recent(self, limit: int = 100) -> list:
        return self._store.audit_entries(limit)
