#!/usr/bin/env python3
"""Compatibility entry point for maintained UI runtime/browser checks.

Build both current UIs first. The retired image/mode TLS harness is historical;
this entry checks current production processes and their server-only bundles.
"""

import subprocess
from pathlib import Path

if __name__ == "__main__":
    subprocess.run(
        ["python3", "scripts/web-browser-journey.py", "--verify-build-secrets"],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
    )
