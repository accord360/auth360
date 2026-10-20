"""Shared standard-library HTTP fixtures for local Auth360 verification scripts."""

import base64
import hashlib
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "Synthetic-Journey-Password-Aa1!"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


@dataclass
class Response:
    status: int
    headers: object
    body: bytes

    @property
    def text(self):
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.body) if self.body else None


class Client:
    def __init__(self, base=None, session=None, *, accept="application/json"):
        self.base = (
            base or os.environ.get("AUTH360_E2E_API_URL", "http://localhost:3001")
        ).rstrip("/")
        self.session = session
        self.accept = accept
        self.opener = build_opener(NoRedirect())

    def request(self, method, path, data=None, *, form=None, headers=None):
        request_headers = {"Accept": self.accept}
        if self.session:
            request_headers["Cookie"] = f"auth360_management_session={self.session}"
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            request_headers["Content-Type"] = "application/json"
        if form is not None:
            body = urlencode(form).encode()
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
        request_headers.update(headers or {})
        request = Request(
            path if path.startswith(("http://", "https://")) else self.base + path,
            data=body,
            method=method,
            headers=request_headers,
        )
        try:
            response = self.opener.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            return Response(response.status, response.headers, response.read())


class Suite:
    def __init__(self):
        self.passed = 0

    def check(self, label, condition):
        if not condition:
            raise AssertionError(f"FAIL: {label}")
        self.passed += 1
        print(f"PASS: {label}", flush=True)

    def status(self, label, response, *expected):
        self.check(f"{label} (HTTP {response.status})", response.status in expected)
        if not response.body:
            return None
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0]
        return (
            response.json()
            if content_type == "application/json" or content_type.endswith("+json")
            else response.text
        )

    def finish(self):
        print(f"{self.passed} checks passed.")


def token_for(log, recipient, *, kind=None):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        for line in reversed(Path(log).read_text(errors="replace").splitlines()):
            if f"recipient={recipient} " in line and (
                kind is None or f"kind={kind} " in line
            ):
                token = re.search(r"[?&]token=([A-Za-z0-9_.-]+)", line)
                if token:
                    return token.group(1)
        time.sleep(0.1)
    raise RuntimeError(
        "No matching local communication link arrived; check the API's local delivery configuration."
    )


def signup(client, suite, log, prefix="journey", email=None):
    email = email or f"{prefix}+{uuid.uuid4().hex}@example.test"
    body = {
        "email": email,
        "display_name": "Journey User",
        "tenant_name": "Journey Tenant",
        "password": PASSWORD,
    }
    suite.status("signup accepted", client.request("POST", "/signup/start", body), 202)
    token = token_for(log, email)
    result = suite.status(
        "signup verified",
        client.request("POST", "/signup/verify", {"token": token}),
        200,
    )
    return email, result, token


def basic(client_id, secret):
    return {
        "Authorization": "Basic "
        + base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    }


def query_value(url, name):
    return parse_qs(urlparse(url).query).get(name, [""])[0]


def pkce():
    verifier = uuid.uuid4().hex + uuid.uuid4().hex
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    return verifier, challenge
