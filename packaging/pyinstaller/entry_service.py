"""Frozen entry script for ValkyrieService.exe. Wraps valkyrie.apps.service:main."""
import sys
from valkyrie.apps.service import main

if __name__ == "__main__":
    sys.exit(main())
