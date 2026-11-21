"""Resumable public bootstrap without reading real installation credentials."""

import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


class Response:
    def __init__(self, value):
        self.body = json.dumps(value).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.body[:limit]


class BootstrapTests(unittest.TestCase):
    def test_first_repeat_and_drift_preserve_secret(self):
        with tempfile.TemporaryDirectory(
            prefix="auth360-bootstrap-fixture-"
        ) as directory:
            root = Path(directory)
            (root / "operator-password").write_text("fixture-operator")
            (root / "bootstrap-password").write_text("fixture-initial")
            identity = {
                "id": "00000000-0000-4000-8000-000000000001",
                "name": "Auth360 platform",
                "signup_policy": "open",
                "status": "active",
                "issuer": "https://login.example.test/directories/00000000-0000-4000-8000-000000000001",
            }
            client = {
                "id": "fixture-client",
                "name": "Auth360 platform console",
                "admission": "verified_directory_members",
                "revision": 1,
                "redirect_uris": ["https://demo.example.test/auth/callback"],
                "post_logout_redirect_uris": ["https://demo.example.test/"],
            }
            issues = []

            def request(req, timeout):
                path = req.full_url.split("http://fixture", 1)[1]
                if path == "/v1/admin/auth/login":
                    return Response({"access_token": "fixture-token"})
                if path == "/v1/admin/identity-directories":
                    return Response({"items": [identity]})
                if path.endswith("/signing-keys"):
                    return Response({"items": [{"status": "active"}]})
                if path.endswith("/clients"):
                    return Response({"items": [client]})
                if path.endswith("/secret"):
                    issues.append(json.loads(req.data))
                    return Response({"client_secret": "issued-private-canary"})
                return Response(identity)

            settings = {
                "AUTH360_BOOTSTRAP_STATE_DIRECTORY": directory,
                "AUTH360_BOOTSTRAP_OUTPUT_FILE": str(root / "published.json"),
                "AUTH360_BOOTSTRAP_API_ORIGIN": "http://fixture",
                "AUTH360_BOOTSTRAP_PUBLIC_API_ORIGIN": "https://login.example.test",
                "AUTH360_BOOTSTRAP_UI_ORIGIN": "https://demo.example.test",
            }
            with (
                patch.dict(os.environ, settings, clear=True),
                patch("urllib.request.urlopen", request),
            ):
                runpy.run_path(str(HERE / "configure.py"))
                first = (root / "platform-oidc.json").read_bytes()
                runpy.run_path(str(HERE / "configure.py"))
                self.assertEqual(len(issues), 1)
                self.assertEqual((root / "platform-oidc.json").read_bytes(), first)
                client["redirect_uris"] = ["https://other.example.test/auth/callback"]
                with self.assertRaisesRegex(RuntimeError, "drift"):
                    runpy.run_path(str(HERE / "configure.py"))
                self.assertEqual(len(issues), 1)
                client["redirect_uris"] = ["https://demo.example.test/auth/callback"]
                (root / "platform-oidc.json").unlink()
                (root / "client-secret-pending").write_text("{}")
                with self.assertRaisesRegex(
                    RuntimeError, "Ambiguous client secret issuance"
                ):
                    runpy.run_path(str(HERE / "configure.py"))
                self.assertEqual(len(issues), 1)


if __name__ == "__main__":
    unittest.main()
