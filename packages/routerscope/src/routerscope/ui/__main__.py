"""``python -m routerscope.ui --db PATH [--port N] [--no-browser]``."""

import sys

from routerscope.ui.server import main

if __name__ == "__main__":
    sys.exit(main())
