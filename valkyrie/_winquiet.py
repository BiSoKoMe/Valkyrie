"""Suppress the console windows that child processes flash on Windows.

The desktop app (``Valkyrie.exe``) and the service host are **windowed** GUI
processes (PyInstaller ``console=False``). On Windows, when such a process
spawns a *console* child — ``sc.exe`` for service status, ``netsh`` for the
firewall, ``powershell`` for restarts, ``unbound`` for the resolver — Windows
allocates a **brand-new console window** for that child and shows it. The SPA
polls service status every couple of seconds, so the user sees a storm of black
``cmd`` windows blinking open and shut. That is the "too many cmds opening and
closing" the product must never do.

Rather than thread a ``creationflags=CREATE_NO_WINDOW`` argument through the
~24 ``subprocess`` call sites scattered across the engine (and risk missing new
ones), we patch ``subprocess.Popen`` **once**, at process start, to add
``CREATE_NO_WINDOW`` whenever the caller has **not** already chosen a console
disposition of its own.

The guard matters: ``CREATE_NO_WINDOW``, ``CREATE_NEW_CONSOLE`` and
``DETACHED_PROCESS`` are mutually exclusive per the Win32 ``CreateProcess``
contract — setting two raises ``ERROR_INVALID_PARAMETER``. So we only inject
our flag when none of those three is present. This deliberately leaves
:func:`valkyrie.web.server._run_detached_ps` (which uses ``DETACHED_PROCESS``
to outlive its parent during a restart) untouched.

This is a **UI/host-process concern only** — it is installed from the app entry
points, never as an import side effect of the library, so tests and the CLI
keep their normal console behaviour.
"""

from __future__ import annotations

import os
import subprocess

# Win32 CreateProcess creation flags (values from processthreadsapi.h).
CREATE_NEW_CONSOLE = 0x00000010
DETACHED_PROCESS = 0x00000008
CREATE_NO_WINDOW = 0x08000000

# If any of these is already set, the caller has explicitly chosen how the
# child's console is handled — do not override it (and never combine our flag
# with a mutually-exclusive one).
_CONSOLE_DISPOSITION = CREATE_NO_WINDOW | CREATE_NEW_CONSOLE | DETACHED_PROCESS

_installed = False


def quiet_flags(creationflags: int) -> int:
    """Return the creation flags to use so the child spawns no console window.

    Adds ``CREATE_NO_WINDOW`` only when the caller has not already chosen a
    console disposition (``CREATE_NO_WINDOW`` / ``CREATE_NEW_CONSOLE`` /
    ``DETACHED_PROCESS``) — those three are mutually exclusive, so an existing
    one is passed through unchanged. Pure and platform-independent so the
    decision can be unit-tested anywhere.
    """
    if creationflags & _CONSOLE_DISPOSITION:
        return creationflags
    return creationflags | CREATE_NO_WINDOW


def install() -> bool:
    """Patch ``subprocess.Popen`` to hide child console windows on Windows.

    Idempotent and a no-op off Windows. Returns ``True`` if the patch is now in
    place (installed here or already installed), ``False`` on non-Windows.
    """
    global _installed
    if os.name != "nt":
        return False
    if _installed:
        return True

    _orig_init = subprocess.Popen.__init__

    def _quiet_init(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        kwargs["creationflags"] = quiet_flags(kwargs.get("creationflags", 0))
        return _orig_init(self, *args, **kwargs)

    # Mark so a double install() (or re-import) doesn't wrap the wrapper.
    _quiet_init._valkyrie_winquiet = True  # type: ignore[attr-defined]
    if not getattr(subprocess.Popen.__init__, "_valkyrie_winquiet", False):
        subprocess.Popen.__init__ = _quiet_init  # type: ignore[assignment,method-assign]
    _installed = True
    return True
