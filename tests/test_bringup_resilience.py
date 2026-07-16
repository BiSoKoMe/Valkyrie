"""The engine must never let an optional subsystem abort startup.

The DNS sinkhole, the IP firewall and the local Unbound resolver are the three
subsystems CI disables via VALKYRIE_SAFE_MODE — which is exactly why a crash in
one of them slipped through to real machines: an unhandled exception there killed
the engine thread while the Windows service still reported RUNNING, so the
desktop app timed out on START ("Taking longer than expected") and never
connected. Each of these must degrade gracefully so the rest of the engine — and
crucially the loopback control API the UI needs — always comes up.

Run: .venv/bin/python -m pytest tests/test_bringup_resilience.py
"""

import inspect

import valkyrie.__main__ as engine_main


def test_dns_bind_failure_is_caught_broadly():
    """A busy DNS port raises OSError (WinError 10048), not PermissionError.
    The catch must be OSError so a port conflict degrades instead of crashing."""
    src = inspect.getsource(engine_main.main)
    assert "except OSError as exc:" in src, "DNS bind must catch OSError"
    assert "except PermissionError:" not in src, (
        "narrow PermissionError catch reintroduces the crash on a busy DNS port")


def test_optional_subsystems_are_guarded():
    """Firewall, Unbound and DNS bringup each route failures through
    _bringup_warn instead of propagating and aborting the engine."""
    src = inspect.getsource(engine_main.main)
    assert src.count("_bringup_warn(console,") >= 3


def test_bringup_warn_never_raises():
    """Logging a bringup failure must itself be crash-proof — even with a broken
    console or none at all — or it would defeat its own purpose."""
    class BadConsole:
        def print(self, *_a, **_k):
            raise RuntimeError("console is broken too")

    engine_main._bringup_warn(BadConsole(), "firewall", OSError("boom"))
    engine_main._bringup_warn(None, "dns_interceptor", ValueError("x"))
    # No assertion needed: the test passes iff neither call raised.
