"""Frozen entry script for ValkyrieUI.exe. Wraps valkyrie.apps.ui:main."""
import sys
from valkyrie.apps.ui import main

if __name__ == "__main__":
    sys.exit(main())
