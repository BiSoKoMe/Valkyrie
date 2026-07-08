"""Fleet control-plane HTTP server (FastAPI).

Thin shell over FleetController. Agent-facing endpoints handle enroll/heartbeat;
operator-facing endpoints serve the fleet console and its JSON.

Endpoints:
  POST /api/agent/enroll      {enroll_token,label,platform,agent_version}
  POST /api/agent/heartbeat   {device_id,device_token,heartbeat}
  GET  /api/fleet             fleet summary + device list
  GET  /api/fleet/{id}        one device's detail
  GET  /                      fleet console (dashboard.html)

Run:
  from valkyrie.fleet.server import run_fleet_server
  run_fleet_server(host="0.0.0.0", port=8091, enroll_token="...")
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from ..config import (
    FLEET_DB_PATH,
    FLEET_ENROLL_TOKEN_ENV,
    FLEET_OFFLINE_AFTER,
    FLEET_SERVER_PORT,
)
from ..updater import UpdateError
from .controller import AuthError, FleetController
from .protocol import EnrollmentRequest, Heartbeat, tokens_equal
from .store import FleetStore

_FLEET_DIR = Path(__file__).parent

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import FileResponse, JSONResponse
    _FASTAPI_OK = True
except ImportError:
    _FASTAPI_OK = False


def create_fleet_app(controller: FleetController, admin_token: str = "",
                     operators=None, audit=None):
    """Build the FastAPI app around an existing controller (used by tests too).

    Authorization for privileged endpoints, in order:
      1. admin_token as a Bearer token -> super-admin (legacy, always allowed);
      2. an operator token (if an OperatorRegistry is supplied) with a
         sufficient role scoped to the target org.
    If neither grants access the request is refused (fail closed). Every
    privileged action is written to the audit log when one is supplied.
    """
    if not _FASTAPI_OK:
        raise ImportError("fastapi is required for the fleet server. "
                          "Run: pip install fastapi uvicorn")

    from .auth import OPERATOR, ADMIN

    app = FastAPI(title="Valkyrie Fleet Control Plane")

    def _bearer(request) -> str:
        h = request.headers.get("authorization", "")
        return h[7:].strip() if h.lower().startswith("bearer ") else ""

    def _authorize(request, required_role: str, org=None):
        """Return the actor name if authorized for (required_role, org), else
        None. admin_token is a super-admin bypass; otherwise an operator token
        is resolved and role/org-checked."""
        bearer = _bearer(request)
        if admin_token and tokens_equal(bearer, admin_token):
            return "admin-token"
        if operators is not None:
            op = operators.authenticate(bearer)
            if op is not None and op.can(required_role, org):
                return op.name
        return None

    def _audit(actor, action, target="", org="", detail=""):
        if audit is not None:
            try:
                audit.record(actor, action, target, org, detail)
            except Exception:
                pass

    @app.post("/api/agent/enroll")
    async def enroll(request: Request):
        body = await _json(request)
        try:
            result = controller.enroll(EnrollmentRequest.from_dict(body))
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        return result.to_dict()

    @app.post("/api/agent/heartbeat")
    async def heartbeat(request: Request):
        body = await _json(request)
        device_id    = str(body.get("device_id", ""))
        device_token = str(body.get("device_token", ""))
        hb = Heartbeat.from_dict(body.get("heartbeat") or {})
        try:
            return controller.heartbeat(device_id, device_token, hb)
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    @app.post("/api/agent/policy")
    async def agent_policy(request: Request):
        body = await _json(request)
        device_id    = str(body.get("device_id", ""))
        device_token = str(body.get("device_token", ""))
        try:
            bundle = controller.get_policy_for_device(device_id, device_token)
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if bundle is None:
            return JSONResponse({"error": "no policy set for this device's org"},
                                status_code=404)
        return bundle

    @app.post("/api/policy")
    async def set_policy(request: Request):
        # operator+ role scoped to the target org. The bundle must also carry a
        # signature that verifies against the pinned policy key (checked in the
        # controller) — RBAC gates WHO can push; the signature gates WHAT.
        body = await _json(request)
        org = str(body.get("org", ""))
        actor = _authorize(request, OPERATOR, org)
        if actor is None:
            return JSONResponse({"error": "operator role required for this org"},
                                status_code=403)
        try:
            result = controller.set_policy(org, body.get("bundle") or {})
        except UpdateError as exc:
            _audit(actor, "set_policy_rejected", org=org, detail=str(exc))
            return JSONResponse({"error": str(exc)}, status_code=400)
        _audit(actor, "set_policy", org=org, detail=f"version={result.get('version')}")
        return result

    @app.post("/api/agent/commands")
    async def agent_commands(request: Request):
        body = await _json(request)
        try:
            return controller.get_commands_for_device(
                str(body.get("device_id", "")), str(body.get("device_token", "")))
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    @app.post("/api/agent/command-result")
    async def agent_command_result(request: Request):
        body = await _json(request)
        try:
            return controller.report_command_result(
                str(body.get("device_id", "")), str(body.get("device_token", "")),
                str(body.get("command_id", "")), body.get("result") or {})
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    @app.post("/api/command")
    async def queue_command(request: Request):
        # operator+ role scoped to the TARGET DEVICE's org.
        body = await _json(request)
        device_id = str(body.get("device_id", ""))
        dev = controller.get_device(device_id)
        dev_org = dev.get("org", "") if dev else ""
        actor = _authorize(request, OPERATOR, dev_org)
        if actor is None:
            return JSONResponse({"error": "operator role required for this device's org"},
                                status_code=403)
        try:
            result = controller.queue_command(device_id, body.get("bundle") or {})
        except UpdateError as exc:
            _audit(actor, "queue_command_rejected", target=device_id, org=dev_org, detail=str(exc))
            return JSONResponse({"error": str(exc)}, status_code=400)
        _audit(actor, "queue_command", target=device_id, org=dev_org,
               detail=result.get("action", ""))
        return result

    @app.post("/api/operators")
    async def create_operator(request: Request):
        # admin-only. Creates an operator account, returns its token ONCE.
        actor = _authorize(request, ADMIN)
        if actor is None or operators is None:
            return JSONResponse({"error": "admin role required (or RBAC not enabled)"},
                                status_code=403)
        body = await _json(request)
        name = str(body.get("name", "")).strip()
        role = str(body.get("role", "viewer"))
        orgs = body.get("orgs") or []
        if not name:
            return JSONResponse({"error": "name required"}, status_code=400)
        try:
            token = operators.add_operator(name, role, orgs)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        _audit(actor, "create_operator", target=name, detail=f"role={role} orgs={orgs}")
        return {"ok": True, "name": name, "role": role, "orgs": orgs, "token": token}

    @app.get("/api/audit")
    async def get_audit(request: Request):
        actor = _authorize(request, ADMIN)
        if actor is None or audit is None:
            return JSONResponse({"error": "admin role required (or audit not enabled)"},
                                status_code=403)
        return {"audit": audit.recent(limit=200)}

    @app.post("/api/agent/detection")
    async def agent_detection(request: Request):
        body = await _json(request)
        try:
            return controller.report_detection(
                str(body.get("device_id", "")), str(body.get("device_token", "")),
                body.get("detection") or {})
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    @app.post("/api/agent/telemetry")
    async def agent_telemetry(request: Request):
        body = await _json(request)
        try:
            return controller.ingest_telemetry(
                str(body.get("device_id", "")), str(body.get("device_token", "")),
                body.get("events") or [])
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    @app.get("/api/fleet/{device_id}/events")
    async def device_events(device_id: str, request: Request):
        # Reading a device's event-level logs is operator+ scoped to its org.
        dev = controller.get_device(device_id)
        if dev is None:
            return JSONResponse({"error": "unknown device"}, status_code=404)
        if _authorize(request, OPERATOR, dev.get("org", "")) is None:
            return JSONResponse({"error": "operator role required for this device's org"},
                                status_code=403)
        return {"events": controller.device_events(device_id)}

    @app.get("/api/alerts")
    async def alerts(org: Optional[str] = None):
        return {"alerts": controller.alerts(org=org)}

    @app.get("/api/fleet")
    async def fleet(org: Optional[str] = None):
        return {
            "summary": controller.fleet_summary(org=org),
            "devices": controller.list_devices(org=org),
        }

    @app.get("/api/fleet/{device_id}")
    async def fleet_device(device_id: str):
        d = controller.get_device(device_id)
        if d is None:
            return JSONResponse({"error": "unknown device"}, status_code=404)
        return d

    @app.get("/")
    async def index():
        html = _FLEET_DIR / "dashboard.html"
        if html.exists():
            return FileResponse(str(html))
        return JSONResponse({"error": "fleet dashboard not found"}, status_code=404)

    return app


async def _json(request) -> dict:
    try:
        data = await request.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "::1", "localhost")


def run_fleet_server(host: str = "0.0.0.0",
                     port: int = FLEET_SERVER_PORT,
                     enroll_token: Optional[str] = None,
                     db_path: Path = FLEET_DB_PATH,
                     policy_public_key_hex: str = "",
                     admin_token: str = "",
                     allow_insecure_http: bool = False,
                     tls_cert: str = "", tls_key: str = "",
                     tls_auto: bool = False,
                     tls_hostname: str = "localhost") -> None:
    """Blocking entrypoint. enroll_token falls back to the env var; if neither
    is set the server refuses to start rather than silently accept anyone.

    Enrollment/device tokens are bearer credentials, so binding a non-loopback
    host over plain HTTP would put them on the wire in cleartext. That is
    refused unless allow_insecure_http=True (which asserts TLS is terminated by
    a reverse proxy in front of this process)."""
    try:
        import uvicorn
    except ImportError:
        raise ImportError("uvicorn is required for the fleet server. "
                          "Run: pip install fastapi uvicorn")

    token = enroll_token or os.environ.get(FLEET_ENROLL_TOKEN_ENV, "")
    if not token:
        raise SystemExit(
            f"Refusing to start: no enrollment token. Set ${FLEET_ENROLL_TOKEN_ENV} "
            f"or pass --fleet-enroll-token so only authorised devices can join."
        )

    # TLS: if requested, resolve cert/key (auto-generating a self-signed pair
    # when --fleet-tls-auto is set). Serving HTTPS directly satisfies the
    # cleartext-token guard without needing --fleet-insecure-http.
    if tls_auto and not (tls_cert and tls_key):
        from .tls import ensure_self_signed
        extra = [host] if not _is_loopback(host) else []
        tls_cert, tls_key = ensure_self_signed(
            Path(db_path).parent / "tls", hostname=tls_hostname, extra_sans=extra)
    tls_on = bool(tls_cert and tls_key)

    if not _is_loopback(host) and not tls_on and not allow_insecure_http:
        raise SystemExit(
            f"Refusing to bind {host} over plain HTTP: enrollment and device "
            f"tokens would cross the network in cleartext. Either enable TLS "
            f"(--fleet-tls-auto, or --fleet-tls-cert/--fleet-tls-key), put a "
            f"TLS-terminating reverse proxy in front and bind 127.0.0.1, or pass "
            f"--fleet-insecure-http to assert TLS is handled upstream."
        )

    from .alerts import AlertManager, console_sink, webhook_sink
    sinks = [console_sink()]
    hook = os.environ.get("VALKYRIE_FLEET_ALERT_WEBHOOK", "")
    if hook:
        sinks.append(webhook_sink(hook))
    alert_manager = AlertManager(sinks=sinks, offline_after=FLEET_OFFLINE_AFTER)

    from .auth import OperatorRegistry, AuditLog
    store = FleetStore(db_path)
    operators = OperatorRegistry(store)
    audit = AuditLog(store)
    controller = FleetController(store, enroll_token=token,
                                 offline_after=FLEET_OFFLINE_AFTER,
                                 policy_public_key_hex=policy_public_key_hex,
                                 alert_manager=alert_manager)
    app = create_fleet_app(controller, admin_token=admin_token,
                           operators=operators, audit=audit)
    uvicorn_kwargs = dict(host=host, port=port, log_level="warning", access_log=False)
    if tls_on:
        uvicorn_kwargs["ssl_certfile"] = tls_cert
        uvicorn_kwargs["ssl_keyfile"] = tls_key
    uvicorn.run(app, **uvicorn_kwargs)
