"""Valkyrie application entry points — one module per shipped executable.

The installed product is deliberately multi-process (see ADR-0017). Each module
here is the ``main()`` that a frozen executable wraps:

    valkyrie/apps/service.py      -> ValkyrieService.exe   (Windows service; the engine)
    valkyrie/apps/ui.py           -> ValkyrieUI.exe        (desktop tray + dashboard)
    valkyrie/apps/cli.py          -> ValkyrieCLI.exe       (command line)
    valkyrie/apps/updater_app.py  -> ValkyrieUpdater.exe   (background updater)

Keeping them thin and import-light means a frozen build of the CLI does not drag
in the whole engine, and the security engine never loads UI code.
"""

__all__ = ["service", "ui", "cli", "updater_app"]
