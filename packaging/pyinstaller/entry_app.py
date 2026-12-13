"""PyInstaller entry point of the launcher (``routerscope-app``)."""

import sys

from routerscope.app import main

if __name__ == "__main__":
    sys.exit(main())
