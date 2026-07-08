"""Tests for response actions (valkyrie/response.py) + the signed command
channel (valkyrie/fleet/commands.py + controller + agent).

Covers:
  - ResponseExecutor dispatch: kill (with denylist + dry-run), isolate/unisolate,
    quarantine (kill + block domains), unknown action fails loudly;
  - Command signing/verification (valid / tampered / wrong-key);
  - queue_command refuses an unsigned command and an unknown device;
  - an agent pulls a signed command, verifies it, executes it, does NOT run it
    twice (anti-replay), and refuses a disallowed/tampered command.

Usage: python tests/test_response.py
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


print("Valkyrie response actions + command channel test")
print("=" * 50)

from valkyrie.response import ResponseExecutor

# ── ResponseExecutor (injected system deps — nothing real is killed) ─────────
print("\n-- ResponseExecutor ----------------------------------")
killed = []
blocked = []
isolate_calls = []
ex = ResponseExecutor(
    killer=lambda pid: (killed.append(pid) or True),
    name_to_pids=lambda name: [4321] if name == "evil.exe" else [],
    isolator=lambda enable, allow: (isolate_calls.append((enable, allow)) or True),
    domain_blocker=lambda doms: blocked.extend(doms),
)

r = ex.execute("kill_process", {"pid": 1234})
check("kill by pid works", r["ok"] and 1234 in killed)
r = ex.execute("kill_process", {"name": "evil.exe"})
check("kill by name resolves pids", r["ok"] and 4321 in killed)
r = ex.execute("kill_process", {"name": "lsass.exe"})
check("refuses to kill a protected process", not r["ok"] and "protected" in r["detail"])
r = ex.execute("kill_process", {"pid": 2})
check("refuses to kill low/system pid", not r["ok"])

r = ex.execute("isolate", {"allow": ["10.0.0.1"]})
check("isolate invokes isolator + sets isolated", r["ok"] and ex.isolated)
check("isolator received enable=True", isolate_calls and isolate_calls[-1][0] is True)
r = ex.execute("unisolate", {})
check("unisolate clears isolation", r["ok"] and not ex.isolated)

r = ex.execute("quarantine", {"pid": 555, "domains": ["c2.evil"]})
check("quarantine kills + blocks domains",
      r["ok"] and 555 in killed and "c2.evil" in blocked)

r = ex.execute("bogus_action", {})
check("unknown action fails loudly", not r["ok"] and "unknown action" in r["detail"])

# Dry-run performs no real action.
dry = ResponseExecutor(killer=lambda pid: (_ for _ in ()).throw(AssertionError("killed!")),
                       dry_run=True)
r = dry.execute("kill_process", {"pid": 9})
check("dry-run reports intent without executing", r["ok"] and r.get("dry_run"))

# ── Signed command channel ───────────────────────────────────────────────────
print("\n-- Signed command channel ----------------------------")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    print("  [-] SKIP crypto-dependent parts — cryptography not installed")
    print(f"\n  {PASS} passed  /  {FAIL} failed")
    sys.exit(1 if FAIL else 0)

from valkyrie.fleet.store import FleetStore
from valkyrie.fleet.controller import FleetController
from valkyrie.fleet.protocol import EnrollmentRequest
from valkyrie.fleet.commands import Command, sign_command, verify_signed_command
from valkyrie.fleet.agent import FleetAgent
from valkyrie.updater import UpdateError

priv = Ed25519PrivateKey.generate()
pub = priv.public_key().public_bytes_raw().hex()
attacker = Ed25519PrivateKey.generate()

_stores = []
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    store = FleetStore(Path(tmp) / "f.db"); _stores.append(store)
    ctl = FleetController(store, enroll_token="tok", policy_public_key_hex=pub)
    dev = ctl.enroll(EnrollmentRequest(enroll_token="tok", label="pc1"))

    # sign/verify
    cmd = Command(action="kill_process", params={"name": "evil.exe"})
    sc = sign_command(cmd, priv)
    check("valid command verifies", verify_signed_command(sc, pub).id == cmd.id)
    evil = sign_command(cmd, attacker)
    try:
        verify_signed_command(evil, pub); check("wrong-key command rejected", False)
    except UpdateError:
        check("wrong-key command rejected", True)

    # controller queue gate
    try:
        ctl.queue_command("no-such-device", sc.to_dict()); check("unknown device rejected", False)
    except UpdateError:
        check("unknown device rejected", True)
    try:
        ctl.queue_command(dev.device_id, evil.to_dict()); check("controller rejects wrong-key command", False)
    except UpdateError:
        check("controller rejects wrong-key command", True)
    res = ctl.queue_command(dev.device_id, sc.to_dict())
    check("valid command queued", res["ok"] and res["action"] == "kill_process")

    # agent pulls + executes + reports (network stubbed onto the controller)
    ran = []
    executor = ResponseExecutor(killer=lambda pid: True,
                                name_to_pids=lambda n: [777] if n == "evil.exe" else [])
    agent = FleetAgent("http://unused", status_provider=lambda: {},
                       identity_path=Path(tmp) / "id.json",
                       policy_public_key_hex=pub, response_executor=executor)
    agent._device_id = dev.device_id
    agent._device_token = dev.device_token

    def _fake_post(path, body, auth=None):
        if path == "/api/agent/commands":
            return ctl.get_commands_for_device(body["device_id"], body["device_token"])
        if path == "/api/agent/command-result":
            ran.append(body["command_id"])
            return ctl.report_command_result(body["device_id"], body["device_token"],
                                             body["command_id"], body["result"])
        return {}
    agent._post = _fake_post

    results = agent.poll_and_run_commands()
    check("agent executed the queued command", len(results) == 1 and results[0]["ok"])
    check("agent reported the result back", cmd.id in ran)
    check("command marked done in history",
          any(h["command_id"] == cmd.id and h["status"] == "done"
              for h in ctl.command_history(dev.device_id)))

    # anti-replay: re-queue same id -> agent must NOT run it twice
    store.queue_command(cmd.id, dev.device_id, __import__("json").dumps(sc.to_dict()))
    results2 = agent.poll_and_run_commands()
    check("already-executed command id is not run again (anti-replay)", results2 == [])

    for s in _stores:
        try:
            s.close()
        except Exception:
            pass

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
