"""Tests for valkyrie._winquiet — hide child console windows on Windows.

The desktop app and service host are windowed processes; on Windows every
console child they spawn (sc.exe, netsh, powershell, unbound) would otherwise
flash a black cmd window. ``_winquiet`` patches ``subprocess.Popen`` once to add
``CREATE_NO_WINDOW`` — but only when the caller has not already chosen a console
disposition, since ``CREATE_NO_WINDOW`` / ``CREATE_NEW_CONSOLE`` /
``DETACHED_PROCESS`` are mutually exclusive per Win32.

The flag decision is a pure function, so it is tested on every platform. The
mutual-exclusion guard is the load-bearing invariant: it must never combine our
flag with ``_run_detached_ps``'s ``DETACHED_PROCESS``.

Run: .venv/bin/python -m pytest tests/deploy/test_winquiet.py
"""

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from valkyrie import _winquiet
from valkyrie._winquiet import (
    CREATE_NEW_CONSOLE,
    CREATE_NO_WINDOW,
    DETACHED_PROCESS,
    quiet_flags,
)

CREATE_NEW_PROCESS_GROUP = 0x00000200  # what _run_detached_ps ORs with DETACHED


def test_bare_call_gets_no_window():
    """A plain spawn (creationflags=0) is hidden."""
    assert quiet_flags(0) == CREATE_NO_WINDOW


def test_detached_process_is_left_alone():
    """_run_detached_ps uses DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP — we
    must NOT add CREATE_NO_WINDOW (mutually exclusive → ERROR_INVALID_PARAMETER)
    and must preserve the caller's flags exactly."""
    detached = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    out = quiet_flags(detached)
    assert out == detached
    assert not (out & CREATE_NO_WINDOW)


def test_new_console_is_left_alone():
    out = quiet_flags(CREATE_NEW_CONSOLE)
    assert out == CREATE_NEW_CONSOLE
    assert not (out & CREATE_NO_WINDOW)


def test_already_no_window_is_idempotent():
    assert quiet_flags(CREATE_NO_WINDOW) == CREATE_NO_WINDOW


def test_unrelated_flags_are_preserved_and_hidden():
    """A flag that is not a console disposition (e.g. CREATE_NEW_PROCESS_GROUP
    on its own) keeps its bits AND gets hidden."""
    out = quiet_flags(CREATE_NEW_PROCESS_GROUP)
    assert out & CREATE_NEW_PROCESS_GROUP
    assert out & CREATE_NO_WINDOW


def test_install_is_noop_off_windows():
    """Off Windows install() reports False and does not wrap Popen."""
    if os.name == "nt":
        return  # real behaviour is covered by the flag tests above
    before = subprocess.Popen.__init__
    assert _winquiet.install() is False
    assert subprocess.Popen.__init__ is before


def test_install_wraps_popen_once_on_windows(monkeypatch):
    """On Windows install() wraps Popen exactly once and the wrapper injects the
    hidden flag. Simulated with a fake nt so the logic is exercised anywhere."""
    monkeypatch.setattr(_winquiet.os, "name", "nt")
    monkeypatch.setattr(_winquiet, "_installed", False)

    captured = {}

    def fake_init(self, *args, **kwargs):
        captured["creationflags"] = kwargs.get("creationflags", 0)

    monkeypatch.setattr(subprocess.Popen, "__init__", fake_init, raising=True)

    assert _winquiet.install() is True
    wrapped = subprocess.Popen.__init__
    assert getattr(wrapped, "_valkyrie_winquiet", False) is True

    # Invoke the wrapper the way subprocess would; the fake records the flags.
    # A plain sentinel stands in for ``self`` (neither wrapper nor fake use it),
    # avoiding a half-built real Popen whose __del__ would emit noise.
    wrapped(object(), ["sc", "query"])
    assert captured["creationflags"] == CREATE_NO_WINDOW
