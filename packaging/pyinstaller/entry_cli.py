"""Frozen entry script for ValkyrieCLI.exe. Wraps valkyrie.apps.cli:main."""
import sys
from valkyrie.apps.cli import main

if __name__ == "__main__":
    sys.exit(main())
