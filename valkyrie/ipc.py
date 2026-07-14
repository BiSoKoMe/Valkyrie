"""Local IPC client — how ValkyrieUI.exe and ValkyrieCLI.exe talk to the service.

The security engine runs inside ``ValkyrieService.exe``. The desktop app and the
command-line tool contain **no** engine; they are thin clients that reach the
service over a loopback HTTP control channel — the same FastAPI surface the
service already hosts (``valkyrie/web/server.py``). This module is the client
half of that boundary.

Transport choice (see ADR-0001): a loopback HTTP+JSON API rather than a named
pipe or Unix socket. Reasons:

  * the service already exposes exactly this API for the dashboard, so we reuse
    a hardened, token-authenticated surface instead of inventing a new one;
  * it is trivially testable and language-agnostic (a future native UI can
    speak it too);
  * it is bound to ``127.0.0.1`` and gated by a per-machine control token that
    only a process able to read ``ProgramData\\Valkyrie\\control_token.txt``
    (i.e. an admin/local user) can obtain — CSRF and LAN peers are rejected by
    the server's existing ``_control_guard``.

Only the Python standard library is used so the frozen CLI/UI stay small and do
not drag in ``requests``/``httpx``.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

from .config import DATA_DIR, WEB_PORT

# The service binds the dashboard/control API here. We always *connect* to
# loopback regardless of the server's bind address — never to a routable IP.
IPC_HOST = "127.0.0.1"
CONTROL_TOKEN_FILE = DATA_DIR / "control_token.txt"


class ServiceUnavailable(RuntimeError):
    """Raised when the Valkyrie service is not reachable on the control port."""


class ControlDenied(RuntimeError):
    """Raised when the service rejects a control action (bad/missing token)."""


def read_control_token() -> Optional[str]:
    """Return the per-machine control token written by the running service, or
    ``None`` if it has not been created yet (service never started)."""
    try:
        tok = CONTROL_TOKEN_FILE.read_text(encoding="utf-8").strip()
        return tok or None
    except OSError:
        return None


@dataclass
class ServiceClient:
    """Blocking client for the local Valkyrie control API.

    ``port`` defaults to the configured dashboard port; ``timeout`` is
    deliberately short so a CLI ``status`` call against a dead service fails
    fast instead of hanging.
    """

    host: str = IPC_HOST
    port: int = WEB_PORT
    timeout: float = 3.0

    # -- low-level -----------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"http://{self.host}:{self.port}{path}"

    def _request(self, method: str, path: str,
                 body: Optional[dict] = None,
                 authenticated: bool = False) -> Any:
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if authenticated:
            token = read_control_token()
            if not token:
                raise ControlDenied(
                    "no control token found — is the service running?")
            headers["x-valkyrie-token"] = token
            # Same-origin marker so the server's Origin check passes for a
            # non-browser client.
            headers["Origin"] = f"http://{self.host}:{self.port}"

        req = urllib.request.Request(
            self._url(path), data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise ControlDenied(
                    f"control action denied by service ({exc.code})") from exc
            # Surface the server's JSON error if present.
            try:
                return json.loads(exc.read().decode("utf-8"))
            except Exception:
                raise ServiceUnavailable(f"HTTP {exc.code} from service") from exc
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as exc:
            raise ServiceUnavailable(
                f"Valkyrie service not reachable on {self.host}:{self.port} "
                f"({exc})") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return raw.decode("utf-8", errors="replace")

    # -- health --------------------------------------------------------------
    def ping(self) -> bool:
        """True if the service answers on the control port."""
        try:
            self._request("GET", "/api/stats")
            return True
        except ServiceUnavailable:
            return False

    # -- read-only queries ---------------------------------------------------
    def stats(self) -> dict:
        return self._request("GET", "/api/stats") or {}

    def events(self) -> list:
        return self._request("GET", "/api/events") or []

    def intelligence(self) -> dict:
        return self._request("GET", "/api/intelligence") or {}

    def telemetry_status(self) -> dict:
        return self._request("GET", "/api/telemetry/status") or {}

    # -- state-changing controls (token-gated) -------------------------------
    def restart(self) -> dict:
        return self._request("POST", "/api/control/restart", body={},
                             authenticated=True) or {}

    def stop(self) -> dict:
        return self._request("POST", "/api/control/stop", body={},
                             authenticated=True) or {}


def default_client() -> ServiceClient:
    """A client pointed at the locally configured control port."""
    return ServiceClient()


__all__ = [
    "ServiceClient", "ServiceUnavailable", "ControlDenied",
    "read_control_token", "default_client", "IPC_HOST", "CONTROL_TOKEN_FILE",
]
