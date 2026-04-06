#!/usr/bin/env python3
"""SteganoPy CLI Entry Point."""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from steganopy.cli.app import main

if __name__ == '__main__':
    main()
