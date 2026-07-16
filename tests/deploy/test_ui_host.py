"""Tests for valkyrie.apps.ui_host — desktop shell logic (no GUI, no real SCM).

The service lifecycle is the load-bearing part of the "zero-friction first
launch": the UI must start the protection service itself and wait until it is
*healthy*, and it must report every failure mode precisely instead of hanging or
failing silently. These tests drive :class:`ServiceController` with injected
status/control callables so every branch is exercised deterministically, and
check the :class:`Bridge` degrades safely when the service is down.

Run: .venv/bin/python -m pytest tests/deploy/test_ui_host.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from valkyrie.apps import ui_host


class FakeClient:
    """Stand-in for ipc.ServiceClient: ping() returns a scripted sequence."""
    port = 8090

    def __init__(self, pings):
        self._pings = list(pings)

    def ping(self):
        return self._pings.pop(0) if self._pings else (self._pings[-1] if self._pings else False)


def _controller(states, controls=None, pings=None, **kw):
    """Build a controller whose status_fn/control_fn/client are scripted."""
    st = iter(states)
    calls = []

    def status_fn():
        try:
            return next(st)
        except StopIteration:
            return states[-1]

    def control_fn(action):
        calls.append(action)
        return (controls or {}).get(action, 0)

    c = ui_host.ServiceController(
        status_fn=status_fn,
        control_fn=control_fn,
        client=FakeClient(pings if pings is not None else [True] * 10),
        sleep=lambda _s: None,
        poll_interval=0.001,
        start_timeout=kw.get("start_timeout", 0.2),
        stop_timeout=kw.get("stop_timeout", 0.2),
    )
    c.calls = calls  # expose for assertions
    return c


# --------------------------------------------------------------------------- #
# ensure_running
# --------------------------------------------------------------------------- #

def test_already_running_short_circuits():
    c = _controller(["running"], pings=[True] * 5)
    res = c.ensure_running()
    assert res["ok"] and res["reason"] == "already_running"
    assert c.calls == []  # never touched the SCM


def test_not_installed_is_reported():
    c = _controller(["not installed"])
    res = c.ensure_running()
    assert not res["ok"] and res["reason"] == "not_installed"
    assert c.calls == []


def test_start_from_stopped_succeeds_when_running():
    # stopped -> (start) -> starting -> running
    c = _controller(["stopped", "starting", "running", "running"],
                    pings=[False, False, False, True, True, True])
    res = c.ensure_running()
    assert res["ok"] and res["reason"] == "started"
    assert c.calls == ["start"]
    assert res["protecting"] is True


def test_running_but_api_not_answering_still_starts():
    """The key real-machine case: the engine PROCESS is up (SCM RUNNING) but its
    loopback control API hasn't finished binding (every ping fails). Protection
    is on — START must SUCCEED, not hard-fail with 'Couldn't start protection'."""
    c = _controller(["stopped", "stopped", "running", "running"],
                    controls={"start": 0}, pings=[False] * 20)
    res = c.ensure_running()
    assert res["ok"] and res["reason"] == "started"
    assert res["protecting"] is True      # engine process up == protecting
    assert res["connected"] is False      # live-data link not up yet


def test_nonzero_rc_but_running_is_success():
    """sc start returns 1056 ('already running') on an auto-started service; the
    SCM says RUNNING, so this is success, not the generic 'error' dialog."""
    c = _controller(["stopped", "stopped", "running", "running"],
                    controls={"start": 1056}, pings=[False] * 10)
    res = c.ensure_running()
    assert res["ok"] and res["reason"] == "started"


def test_permission_denied_surfaces_reason():
    # sc access-denied exit code is 5; never becomes healthy.
    c = _controller(["stopped", "stopped", "stopped"],
                    controls={"start": 5}, pings=[False] * 10, start_timeout=0.05)
    res = c.ensure_running()
    assert not res["ok"] and res["reason"] == "permission_denied"


def test_timeout_when_never_healthy():
    c = _controller(["stopped", "starting", "starting"],
                    controls={"start": 0}, pings=[False] * 20, start_timeout=0.05)
    res = c.ensure_running()
    assert not res["ok"] and res["reason"] == "timeout"


def test_permission_error_from_control_is_caught():
    def boom(_action):
        raise PermissionError("denied")
    c = ui_host.ServiceController(
        status_fn=lambda: "stopped", control_fn=boom,
        client=FakeClient([False]), sleep=lambda _s: None)
    res = c.ensure_running()
    assert not res["ok"] and res["reason"] == "permission_denied"


# --------------------------------------------------------------------------- #
# stop
# --------------------------------------------------------------------------- #

def test_stop_waits_until_not_running():
    c = _controller(["running", "stopping", "stopped"],
                    controls={"stop": 0}, pings=[True, False, False])
    res = c.stop()
    assert res["ok"] and res["reason"] == "stopped"
    assert c.calls == ["stop"]


def test_stop_when_not_installed_is_noop_ok():
    c = _controller(["not installed"])
    res = c.stop()
    assert res["ok"] and res["reason"] == "not_installed"


# --------------------------------------------------------------------------- #
# snapshot
# --------------------------------------------------------------------------- #

def test_snapshot_shape():
    c = _controller(["running"], pings=[True])
    snap = c.snapshot()
    for k in ("service_state", "installed", "running", "healthy", "connected",
              "protecting", "transitioning"):
        assert k in snap
    assert snap["protecting"] is True


def test_snapshot_protecting_without_api_connection():
    """Engine RUNNING but control API not answering: protecting True (engine is
    enforcing), connected/healthy False (no live-data link yet)."""
    c = _controller(["running"], pings=[False])
    snap = c.snapshot()
    assert snap["protecting"] is True
    assert snap["connected"] is False and snap["healthy"] is False


def test_snapshot_not_healthy_when_stopped():
    c = _controller(["stopped"], pings=[True])
    snap = c.snapshot()
    assert snap["running"] is False and snap["protecting"] is False


# --------------------------------------------------------------------------- #
# first-run flag (per-user)
# --------------------------------------------------------------------------- #

def test_first_run_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("VALKYRIE_USER_DATA", str(tmp_path))
    from valkyrie import platform_paths
    platform_paths.reset_cache()
    try:
        assert ui_host.is_first_run() is True
        ui_host.mark_intro_seen()
        assert ui_host.is_first_run() is False
        assert ui_host.load_ui_state().get("intro_seen") is True
    finally:
        platform_paths.reset_cache()


# --------------------------------------------------------------------------- #
# Bridge degradation
# --------------------------------------------------------------------------- #

def test_bridge_live_safe_when_service_down():
    c = _controller(["stopped"], pings=[False])
    b = ui_host.Bridge(controller=c, client=FakeClient([False]))
    live = b.live()
    assert live["status"]["protecting"] is False
    assert live["stats"] == {} and live["events"] == []


def test_bridge_open_external_rejects_non_http():
    b = ui_host.Bridge(controller=_controller(["running"], pings=[True]))
    assert b.open_external("file:///etc/passwd") is False
    assert b.open_external("calc.exe") is False


def test_bridge_app_info_has_version_and_port():
    b = ui_host.Bridge(controller=_controller(["running"], pings=[True]),
                       client=FakeClient([True]))
    info = b.app_info()
    assert "version" in info and info["web_port"] == 8090


def test_bridge_system_log_reads_file(tmp_path, monkeypatch):
    """system_log tails Valkyrie's operational log off disk (works with the
    engine down) and always returns a path + a list of lines."""
    log_dir = tmp_path / "Logs"
    log_dir.mkdir()
    (log_dir / "valkyrie-events.log").write_text(
        "2026-07-16 00:00:00 INFO ValkyrieShield service starting\n"
        "2026-07-16 00:00:03 ERROR engine crashed during startup/run\n",
        encoding="utf-8")
    import valkyrie.config as cfg
    monkeypatch.setattr(cfg, "LOG_DIR", log_dir, raising=False)

    b = ui_host.Bridge(controller=_controller(["stopped"], pings=[False]))
    out = b.system_log(limit=50)
    assert out["path"].endswith("valkyrie-events.log")
    assert any("engine crashed" in ln for ln in out["lines"])


def test_bridge_system_log_missing_file_is_safe(tmp_path, monkeypatch):
    import valkyrie.config as cfg
    monkeypatch.setattr(cfg, "LOG_DIR", tmp_path / "nope", raising=False)
    b = ui_host.Bridge(controller=_controller(["stopped"], pings=[False]))
    out = b.system_log()
    assert out["lines"] == [] and "valkyrie-events.log" in out["path"]
