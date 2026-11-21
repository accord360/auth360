"""Verify production SSR stylesheet links resolve to CSS, not HTML error pages."""

import argparse
import os
import socket
import subprocess
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin
from urllib.request import urlopen


class Stylesheets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.hrefs.append(attrs["href"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", default="http://localhost:3000")
    parser.add_argument(
        "--built", action="store_true", help="Start and stop the local production build"
    )
    args = parser.parse_args()
    process = None
    if args.built:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        args.origin = f"http://127.0.0.1:{port}"
        env = dict(
            os.environ,
            PORT=str(port),
            HOST="127.0.0.1",
            AUTH360_PLATFORM_UI_ENVIRONMENT="local",
            AUTH360_PLATFORM_UI_ORIGIN=args.origin,
            AUTH360_PLATFORM_API_URL="http://127.0.0.1:9",
            AUTH360_PLATFORM_BFF_KEYS="asset-smoke-fixture-key-" * 3,
        )
        env.pop("AUTH360_PLATFORM_BFF_KEYS_FILE", None)
        process = subprocess.Popen(
            ["vp", "exec", "node", ".output/server/index.mjs"],
            cwd=Path(__file__).resolve().parents[1] / "apps/auth360-ui",
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    try:
        if process:
            for _ in range(50):
                try:
                    with urlopen(args.origin, timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError("Production UI did not start")
        verify(args.origin)
    finally:
        if process:
            import signal

            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=10)


def verify(origin):
    for path in ["/", "/workspaces"]:
        url = urljoin(origin, path)
        with urlopen(url, timeout=10) as response:
            html = response.read().decode()
        styles = Stylesheets()
        styles.feed(html)
        assert styles.hrefs, f"No SSR stylesheet on {path}"
        for href in styles.hrefs:
            with urlopen(urljoin(url, href), timeout=10) as response:
                assert response.status == 200
                assert response.headers.get_content_type() == "text/css", href
                assert b".console-main" in response.read(), href
    print("Platform production SSR stylesheets resolve with CSS content type")


if __name__ == "__main__":
    main()
