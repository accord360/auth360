"""Production UI mount/standalone smoke test; temporary listeners always terminate."""

import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "apps/customer-identity-ui"
mount = "/customer-identity/11111111-1111-4111-8111-111111111111"
for base in ["", mount]:
    env = {
        **os.environ,
        "CUSTOMER_UI_ENVIRONMENT": "local",
        "CUSTOMER_UI_PUBLIC_ORIGIN": "http://localhost:43122",
        "CUSTOMER_UI_BASE_PATH": base,
        "API_URL": "http://127.0.0.1:9",
        "CUSTOMER_UI_SESSION_KEYS": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        "HOST": "127.0.0.1",
        "PORT": "43122",
    }
    with open("/tmp/auth360-mounted-runtime.log", "w") as log:
        proc = subprocess.Popen(
            ["node", "scripts/start.mjs"], cwd=root, env=env, stdout=log, stderr=log
        )
        try:
            for i in range(60):
                try:
                    response = urllib.request.urlopen(
                        "http://localhost:43122" + base + "/admin/login", timeout=1
                    )
                    break
                except (OSError, urllib.error.URLError):
                    if proc.poll() is not None:
                        raise RuntimeError("UI exited; inspect runtime log")
                    time.sleep(0.25)
            else:
                raise RuntimeError("UI did not start")
            html = response.read().decode()
            assert response.status == 200
            assert f'action="{base}/admin/login"' in html, html[:500]
            assert "<script" not in html or "react" not in html
            assert any(
                f"Path={base}/" in cookie
                for cookie in response.headers.get_all("Set-Cookie")
            )
            for asset in re.findall(r'(?:href|src)="([^"]+\.(?:css|svg))"', html):
                assert asset.startswith(base + "/"), asset
                assert (
                    urllib.request.urlopen("http://localhost:43122" + asset).status
                    == 200
                ), asset

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args):
                    return None

            opener = urllib.request.build_opener(NoRedirect)
            current = "http://localhost:43122" + base + "/"
            for attempt in range(4):
                try:
                    landing = opener.open(current).read().decode()
                    break
                except urllib.error.HTTPError as error:
                    print(
                        "redirect", error.code, current, error.headers.get("Location")
                    )
                    current = urllib.parse.urljoin(
                        current, error.headers.get("Location", "")
                    )
            else:
                raise RuntimeError("redirect loop")
            assert f'href="{base}/admin/login"' in landing
            assert "__AUTH360_CUSTOMER_BASE__" not in landing
            scripts = re.findall(r'<script[^>]+src="([^"]+)"', landing)
            for asset in scripts:
                assert asset.startswith(base + "/"), asset
                assert (
                    urllib.request.urlopen("http://localhost:43122" + asset).status
                    == 200
                ), asset
            print(
                "PASS",
                base or "standalone",
                "native form, scoped cookie, CSS/favicon and hydrated landing assets",
                len(scripts),
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
