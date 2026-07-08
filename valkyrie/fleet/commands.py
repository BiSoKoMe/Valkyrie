"""Signed response commands — operator → device action delivery.

A Command is an instruction to run a ResponseExecutor action on a specific
device (kill_process, isolate, quarantine, ...). Like policies, commands are
Ed25519-signed by the operator key and verified by the agent before execution,
so even a compromised transport or control plane cannot make an agent take a
destructive action the operator didn't sign.

Replay/duplication is handled by the unique command id: an agent tracks the
ids it has already executed and never runs one twice.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field

from ..updater import UpdateError, verify_ed25519

# Actions an agent will accept. An action outside this set is refused even if
# validly signed (defence against a future/hostile action name).
ALLOWED_ACTIONS = frozenset({
    "kill_process", "isolate", "unisolate", "quarantine",
})


@dataclass
class Command:
    action: str
    params: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    issued_at: float = 0.0

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {"id": self.id, "action": self.action,
             "params": self.params, "issued_at": self.issued_at},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")

    def to_dict(self) -> dict:
        return {"id": self.id, "action": self.action,
                "params": self.params, "issued_at": self.issued_at}

    @classmethod
    def from_dict(cls, d: dict) -> "Command":
        if not isinstance(d, dict):
            raise UpdateError("command is not an object")
        action = str(d.get("action", ""))
        if action not in ALLOWED_ACTIONS:
            raise UpdateError(f"disallowed command action: {action!r}")
        params = d.get("params") or {}
        if not isinstance(params, dict):
            raise UpdateError("command params must be an object")
        return cls(
            action=action, params=params,
            id=str(d.get("id") or uuid.uuid4().hex),
            issued_at=float(d.get("issued_at", 0.0)),
        )


@dataclass
class SignedCommand:
    command: Command
    signature_hex: str

    def to_dict(self) -> dict:
        return {"command": self.command.to_dict(), "signature": self.signature_hex}

    @classmethod
    def from_dict(cls, d: dict) -> "SignedCommand":
        if not isinstance(d, dict) or "command" not in d:
            raise UpdateError("malformed signed-command bundle")
        return cls(command=Command.from_dict(d.get("command") or {}),
                   signature_hex=str(d.get("signature", "")))


def sign_command(command: Command, private_key) -> SignedCommand:
    sig = private_key.sign(command.canonical_bytes())
    return SignedCommand(command=command, signature_hex=sig.hex())


def verify_signed_command(bundle: SignedCommand, public_key_hex: str) -> Command:
    try:
        sig = bytes.fromhex(bundle.signature_hex)
    except ValueError as exc:
        raise UpdateError(f"command signature is not valid hex: {exc}")
    verify_ed25519(bundle.command.canonical_bytes(), sig, public_key_hex)
    return bundle.command
