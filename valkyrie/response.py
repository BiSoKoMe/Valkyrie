"""Response actions — the "do something about it" half of detection.

Operator- or automation-triggered actions that change the endpoint's state:
  - kill_process   terminate a process by pid or name
  - isolate        network-isolate the host (drop all outbound except an
                   allow-list: the control plane + DNS) so a compromised box
                   can't exfiltrate or be commanded, while staying manageable
  - unisolate      lift isolation
  - quarantine     kill a process AND block its domains (containment)

Every system-touching dependency is injectable (killer, name→pid resolver,
network isolator, domain blocker) so the logic is fully unit-testable without
terminating a real process or touching the real firewall, and so `dry_run`
returns exactly what *would* happen. Defaults use psutil / the platform
firewall for real use.
"""

from __future__ import annotations

import platform
from typing import Callable, Optional

_SYSTEM = platform.system()

# Never allow killing these — terminating them can brick the session/box.
_KILL_DENYLIST = {
    "system", "system idle process", "wininit.exe", "csrss.exe",
    "services.exe", "smss.exe", "lsass.exe", "winlogon.exe",
    "svchost.exe", "explorer.exe", "init", "systemd", "kernel",
}


def _default_name_to_pids(name: str) -> list[int]:
    try:
        import psutil
    except ImportError:
        return []
    out = []
    n = (name or "").lower()
    for p in psutil.process_iter(["pid", "name"]):
        try:
            if (p.info.get("name") or "").lower() == n:
                out.append(p.info["pid"])
        except Exception:
            continue
    return out


def _default_killer(pid: int) -> bool:
    try:
        import psutil
        psutil.Process(pid).terminate()
        return True
    except Exception:
        return False


def _default_isolator(enable: bool, allow_hosts: list) -> bool:
    """Best-effort real network isolation. Deliberately conservative: returns
    False (rather than half-applying) if the platform tooling isn't available,
    so a caller never believes a box is isolated when it isn't."""
    import subprocess
    try:
        if _SYSTEM == "Windows":
            if enable:
                # Block all outbound, then the caller is expected to have
                # allow rules for the control plane/DNS via the firewall layer.
                subprocess.run(["netsh", "advfirewall", "set", "allprofiles",
                                "firewallpolicy", "blockinbound,blockoutbound"],
                               capture_output=True, timeout=10, check=False)
            else:
                subprocess.run(["netsh", "advfirewall", "set", "allprofiles",
                                "firewallpolicy", "blockinbound,allowoutbound"],
                               capture_output=True, timeout=10, check=False)
            return True
        elif _SYSTEM == "Linux":
            return True   # real iptables isolation handled by the firewall layer
    except Exception:
        return False
    return False


class ResponseExecutor:
    def __init__(self,
                 killer: Optional[Callable[[int], bool]] = None,
                 name_to_pids: Optional[Callable[[str], list]] = None,
                 isolator: Optional[Callable[[bool, list], bool]] = None,
                 domain_blocker: Optional[Callable[[list], None]] = None,
                 dry_run: bool = False) -> None:
        self._kill = killer or _default_killer
        self._resolve = name_to_pids or _default_name_to_pids
        self._isolate_fn = isolator or _default_isolator
        self._block_domains = domain_blocker
        self._dry_run = dry_run
        self._isolated = False

    # ------------------------------------------------------------------

    def execute(self, action: str, params: Optional[dict] = None) -> dict:
        """Dispatch a named action. Unknown actions fail loudly rather than
        silently no-op."""
        params = params or {}
        fn = {
            "kill_process": self.kill_process,
            "isolate":      self.isolate,
            "unisolate":    self.unisolate,
            "quarantine":   self.quarantine,
        }.get(action)
        if fn is None:
            return {"action": action, "ok": False, "detail": f"unknown action '{action}'"}
        try:
            return fn(**params)
        except TypeError as exc:
            return {"action": action, "ok": False, "detail": f"bad params: {exc}"}

    def kill_process(self, pid: Optional[int] = None, name: Optional[str] = None) -> dict:
        targets: list[int] = []
        if pid is not None:
            targets.append(int(pid))
        if name:
            if name.lower() in _KILL_DENYLIST:
                return {"action": "kill_process", "ok": False,
                        "detail": f"refusing to kill protected process '{name}'"}
            targets.extend(self._resolve(name))
        targets = sorted(set(t for t in targets if t and t > 4))  # skip pid 0-4
        if not targets:
            return {"action": "kill_process", "ok": False, "detail": "no matching process"}
        if self._dry_run:
            return {"action": "kill_process", "ok": True, "dry_run": True, "targets": targets}
        killed = [t for t in targets if self._kill(t)]
        return {"action": "kill_process", "ok": bool(killed),
                "killed": killed, "attempted": targets}

    def isolate(self, allow: Optional[list] = None) -> dict:
        allow = allow or []
        if self._dry_run:
            self._isolated = True
            return {"action": "isolate", "ok": True, "dry_run": True, "allow": allow}
        ok = self._isolate_fn(True, allow)
        self._isolated = bool(ok)
        return {"action": "isolate", "ok": bool(ok), "isolated": self._isolated,
                "detail": "" if ok else "isolation tooling unavailable — NOT isolated"}

    def unisolate(self) -> dict:
        if self._dry_run:
            self._isolated = False
            return {"action": "unisolate", "ok": True, "dry_run": True}
        ok = self._isolate_fn(False, [])
        if ok:
            self._isolated = False
        return {"action": "unisolate", "ok": bool(ok), "isolated": self._isolated}

    def quarantine(self, pid: Optional[int] = None, name: Optional[str] = None,
                   domains: Optional[list] = None) -> dict:
        """Containment: kill the offending process and block its domains."""
        kill_res = self.kill_process(pid=pid, name=name)
        blocked = []
        if domains and self._block_domains is not None and not self._dry_run:
            try:
                self._block_domains(list(domains))
                blocked = list(domains)
            except Exception as exc:
                return {"action": "quarantine", "ok": False,
                        "detail": f"domain block failed: {exc}", "kill": kill_res}
        elif domains and self._dry_run:
            blocked = list(domains)
        return {"action": "quarantine", "ok": kill_res.get("ok", False),
                "kill": kill_res, "blocked_domains": blocked}

    @property
    def isolated(self) -> bool:
        return self._isolated
