# pyfirewall - a small packet filtering firewall
# Copyright (c) 2026 Ahmad Alhalawani - MIT License (see LICENSE)

# entry point used to build the standalone exe / linux binary with PyInstaller
# (PyInstaller can't run pyfirewall/__main__.py directly because of its relative imports)

import sys

from pyfirewall.cli import main

if __name__ == "__main__":
    sys.exit(main())
