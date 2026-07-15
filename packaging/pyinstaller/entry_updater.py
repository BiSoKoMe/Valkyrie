"""Frozen entry script for ValkyrieUpdater.exe. Wraps valkyrie.apps.updater_app:main."""
import sys
from valkyrie.apps.updater_app import main

if __name__ == "__main__":
    sys.exit(main())
