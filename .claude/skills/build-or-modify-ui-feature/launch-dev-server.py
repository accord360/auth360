#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Launch a Dioxus web/fullstack app's dev server and block until it is
actually serving, so a caller can then drive it (e.g. via claude-in-chrome)
instead of guessing with a fixed sleep.

Usage: launch-dev-server.py <app-dir> [--port PORT] [--max-wait SECONDS]
  app-dir     directory containing the app's Dioxus.toml
  --port      default 8080
  --max-wait  default 90 (first-time compiles are slow; polling, not a fixed
              sleep, is what makes this safe to leave low)
"""

import argparse
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("localhost", port)) == 0


def responds(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://localhost:{port}/", timeout=1):
            return True
    except (urllib.error.URLError, ConnectionError, TimeoutError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app_dir", type=Path)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--max-wait", type=int, default=90)
    args = parser.parse_args()

    app_dir = args.app_dir.resolve()
    port = args.port
    max_wait = args.max_wait

    if not (app_dir / "Dioxus.toml").is_file():
        print(f"error: {app_dir}/Dioxus.toml not found - pass the Dioxus crate directory", file=sys.stderr)
        return 1

    if port_in_use(port):
        print(
            f"error: port {port} is already in use. If that's your own dev server, "
            "skip this script and drive it directly instead of launching a second "
            "copy of the app.",
            file=sys.stderr,
        )
        return 1

    log_path = Path(f"/tmp/dx-serve-{port}.log")
    log = log_path.open("w")
    proc = subprocess.Popen(
        ["dx", "serve", "--web", "--port", str(port)],
        cwd=app_dir,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )

    waited = 0
    while not responds(port):
        if proc.poll() is not None:
            print(f"error: dx serve exited early (code {proc.returncode}) - see {log_path}", file=sys.stderr)
            return 1
        time.sleep(1)
        waited += 1
        if waited >= max_wait:
            print(f"error: no response on http://localhost:{port}/ after {max_wait}s - see {log_path}", file=sys.stderr)
            proc.terminate()
            return 1

    print(f"ready: http://localhost:{port}/  (pid {proc.pid}, log {log_path})")
    print(f"stop with: kill {proc.pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
