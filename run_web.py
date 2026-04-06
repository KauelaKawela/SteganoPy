#!/usr/bin/env python3
"""SteganoPy Web Interface Entry Point."""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from steganopy.web.app import create_app

if __name__ == '__main__':
    app = create_app()
    print("\n🎵 SteganoPy Web Interface")
    print("━" * 40)
    print("  → http://localhost:8666")
    print("━" * 40)
    print("  Press Ctrl+C to stop\n")
    app.run(debug=True, host='0.0.0.0', port=8666)
