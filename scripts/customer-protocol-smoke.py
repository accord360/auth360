# /// script
# dependencies = ["aiosmtpd", "cryptography"]
# ///
"""Independent, test-only native-form UI/RP; owns disposable API, SMTP and PostgreSQL fixtures."""

import base64
import email
import email.policy
import hashlib
import html
import importlib.util
import json
import os
import re
import secrets
import signal
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aiosmtpd.controller import Controller
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

ROOT = Path(__file__).resolve().parents[1]
STATE = {}
SESSIONS = {}
MESSAGES = []


def b64(value):
    """URL-safe unpadded encoding used by the independent RP."""
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def decode(value):
    """Decode a compact JWT segment."""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def api(path, data=None, token=None, method=None, headers=None, form=False):
    """Server-side HTTP only; secrets never enter browser hydration or storage."""
    headers = dict(headers or {})
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if data is not None:
        headers["Content-Type"] = (
            "application/x-www-form-urlencoded" if form else "application/json"
        )
        body = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
    request = urllib.request.Request(STATE["api"] + path, body, headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def checked(path, data=None, token=None, method=None, headers=None, form=False):
    """Fail without printing credential-bearing responses."""
    status, result = api(path, data, token, method, headers, form)
    assert 200 <= status < 300, (
        f"fixture API operation failed: {method or 'request'} {path}: {status}"
    )
    return result


def token_request(data):
    """Confidential RP authentication is independent of customer sessions."""
    basic = base64.b64encode(
        (STATE["client"] + ":" + STATE["secret"]).encode()
    ).decode()
    return checked(
        STATE["protocol"] + "/token",
        data,
        headers={"Authorization": "Basic " + basic},
        form=True,
    )


def verify_id_token(token, nonce):
    """Independently verify ES256 signature and OIDC claims using cryptography, not product code."""
    head, payload, signature = token.split(".")
    header, claims = json.loads(decode(head)), json.loads(decode(payload))
    assert header["alg"] == "ES256"
    jwks = checked(f"/directories/{STATE['directory']}/jwks")
    key = next(key for key in jwks["keys"] if key["kid"] == header["kid"])
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(decode(key["x"])),
        int.from_bytes(decode(key["y"])),
        ec.SECP256R1(),
    ).public_key()
    raw = decode(signature)
    assert len(raw) == 64
    public.verify(
        utils.encode_dss_signature(int.from_bytes(raw[:32]), int.from_bytes(raw[32:])),
        (head + "." + payload).encode(),
        ec.ECDSA(hashes.SHA256()),
    )
    assert claims["iss"] == STATE["issuer"] and claims["aud"] == STATE["client"]
    assert claims["nonce"] == nonce and claims["sub"] and claims["exp"] > time.time()
    assert claims["iat"] <= time.time() + 5
    return claims


class Mail:
    """In-memory SMTP sink used only by this explicitly local fixture."""

    async def handle_DATA(self, server, session, envelope):
        MESSAGES.append(
            email.message_from_bytes(
                envelope.original_content, policy=email.policy.default
            )
        )
        return "250 accepted"


class Handler(BaseHTTPRequestHandler):
    """No JavaScript, no hydration; all credentials and protocol state stay server-side."""

    def log_message(self, *_):
        pass

    def context(self):
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        name = (
            "fixture_rp"
            if self.server.server_port == STATE["rp_port"]
            else "fixture_ui"
        )
        key = cookies[name].value if name in cookies else None
        if key not in SESSIONS:
            key = secrets.token_urlsafe(32)
            SESSIONS[key] = {"csrf": secrets.token_urlsafe(32)}
        self.cookie = f"{name}={key}; HttpOnly; SameSite=Lax; Path=/"
        return SESSIONS[key]

    def reply(self, body="", location=None, status=200):
        self.send_response(303 if location else status)
        self.send_header("Set-Cookie", self.cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; form-action 'self' {STATE['rp']} {STATE['ui']}; base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(
            (
                "<!doctype html><html><title>Customer test fixture</title><body>"
                + body
                + "</body></html>"
            ).encode()
        )

    def form(self, session, title, action, fields=""):
        self.reply(
            f'<h1>{title}</h1><form method="post" action="{action}"><input type="hidden" name="csrf" value="{session["csrf"]}">{fields}<button>{title}</button></form>'
        )

    def do_GET(self):
        session = self.context()
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        try:
            if url.path == "/register":
                self.form(
                    session,
                    "Register",
                    "/register",
                    '<label>Email<input name="identifier" type="email" required></label><label>Name<input name="display_name" required></label><label>Password<input name="password" type="password" required></label>',
                )
            elif url.path.endswith("/activation"):
                session["activation"] = query["token"]
                self.reply(location="/activate")
            elif url.path == "/activate":
                self.form(session, "Activate", "/activate")
            elif "interaction" in query:
                session["interaction"] = query["interaction"]
                self.reply(location="/login")
            elif url.path == "/login":
                self.form(
                    session,
                    "Sign in",
                    "/login",
                    '<label>Email<input name="identifier" type="email" required></label><label>Password<input name="password" type="password" required></label>',
                )
            elif url.path == "/consent":
                view = self.interaction(session)
                self.form(
                    session,
                    "Approve",
                    "/consent",
                    "<p>"
                    + html.escape(
                        view["client_name"] + " — " + " ".join(view["scopes"])
                    )
                    + "</p>",
                )
            elif url.path == "/start":
                session.update(
                    state=secrets.token_urlsafe(32),
                    nonce=secrets.token_urlsafe(32),
                    verifier=secrets.token_urlsafe(48),
                )
                params = {
                    "response_type": "code",
                    "client_id": STATE["client"],
                    "redirect_uri": STATE["rp"] + "/callback",
                    "scope": "openid email",
                    "state": session["state"],
                    "nonce": session["nonce"],
                    "code_challenge": b64(
                        hashlib.sha256(session["verifier"].encode()).digest()
                    ),
                    "code_challenge_method": "S256",
                }
                if STATE.get("organization_id"):
                    params["organization_id"] = STATE["organization_id"]
                self.reply(
                    location=STATE["api"]
                    + STATE["protocol"]
                    + "/authorize?"
                    + urllib.parse.urlencode(params)
                )
            elif url.path == "/callback":
                assert secrets.compare_digest(query["state"], session.pop("state"))
                tokens = token_request(
                    {
                        "grant_type": "authorization_code",
                        "code": query["code"],
                        "redirect_uri": STATE["rp"] + "/callback",
                        "code_verifier": session.pop("verifier"),
                    }
                )
                session["claims"] = verify_id_token(
                    tokens["id_token"], session["nonce"]
                )
                session["tokens"] = tokens
                self.reply(location="/dashboard")
            elif url.path == "/dashboard":
                body = "<h1>Signed in</h1><p>Independent signature, issuer, audience, nonce and expiry verified.</p>"
                for action in ["Refresh", "UserInfo", "Logout"]:
                    body += f'<form method="post" action="/{action.lower()}"><input type="hidden" name="csrf" value="{session["csrf"]}"><button>{action}</button></form>'
                self.reply(body)
            elif url.path == "/signedout":
                self.reply(
                    "<h1>Signed out</h1><p>Session and refresh family revoked.</p>"
                )
            elif url.path == "/fixture-mail":
                # Test-controller-only endpoint; never part of a production UI.
                link = ""
                for message in MESSAGES:
                    body = (
                        message.get_body(preferencelist=("plain",)).get_content()
                        if message.is_multipart()
                        else message.get_content()
                    )
                    found = re.search(
                        r"http://[^\s<>]+/activation\?token=[^\s<>]+", body
                    )
                    if found:
                        link = found[0]
                self.reply(html.escape(link))
            else:
                self.reply(status=404)
        except Exception as error:  # noqa: BLE001 — sanitize all fixture HTTP failures; report type only.
            STATE["failure"] = type(error).__name__
            self.reply("Fixture request failed", status=500)

    def interaction(self, session, suffix="", data=None):
        handle = session["interaction"]
        return checked(
            STATE["directory_path"] + "/interactions/" + handle.split(".")[0] + suffix,
            data,
            session.get("customer_session"),
            headers={"Origin": STATE["ui"], "X-Interaction-Proof": handle},
        )

    def do_POST(self):
        session = self.context()
        data = dict(
            urllib.parse.parse_qsl(
                self.rfile.read(int(self.headers["Content-Length"])).decode()
            )
        )
        try:
            assert secrets.compare_digest(data.pop("csrf"), session["csrf"])
            if self.path == "/register":
                checked(STATE["directory_path"] + "/auth/signup", data)
                self.reply("<h1>Check your email</h1>")
            elif self.path == "/activate":
                checked(
                    STATE["directory_path"] + "/auth/activation",
                    {"token": session.pop("activation")},
                )
                users = checked(STATE["admin_path"] + "/users", token=STATE["admin"])
                user = next(
                    user
                    for user in users["items"]
                    if user["identifier"] == "browser@example.test"
                )
                checked(
                    STATE["admin_path"] + "/clients/" + STATE["client"] + "/users",
                    {"subject_id": user["id"]},
                    STATE["admin"],
                )
                self.reply(
                    '<h1>Activated</h1><a href="'
                    + STATE["rp"]
                    + '/start">Open relying party</a>'
                )
            elif self.path == "/login":
                session["customer_session"] = checked(
                    STATE["directory_path"] + "/auth/login", data
                )["access_token"]
                self.interaction(session, "/authenticate", {})
                self.reply(location="/consent")
            elif self.path == "/consent":
                self.reply(
                    location=self.interaction(session, "/consent", {"approve": True})[
                        "redirect_uri"
                    ]
                )
            elif self.path == "/refresh":
                tokens = token_request(
                    {
                        "grant_type": "refresh_token",
                        "refresh_token": session["tokens"]["refresh_token"],
                    }
                )
                assert tokens["refresh_token"] != session["tokens"]["refresh_token"]
                session["tokens"].update(tokens)
                self.reply('<h1>Refreshed</h1><a href="/dashboard">Dashboard</a>')
            elif self.path == "/userinfo":
                info = checked(
                    STATE["protocol"].replace("/oauth", "/oidc") + "/userinfo",
                    token=session["tokens"]["access_token"],
                )
                assert info["sub"] == session["claims"]["sub"] and info[
                    "email"
                ] == STATE.get("expected_email", "browser@example.test")
                self.reply(
                    '<h1>UserInfo verified</h1><a href="/dashboard">Dashboard</a>'
                )
            elif self.path == "/logout":
                result = checked(
                    STATE["protocol"].replace("/oauth", "/oidc") + "/logout",
                    {
                        "id_token_hint": session["tokens"]["id_token"],
                        "post_logout_redirect_uri": STATE["rp"] + "/signedout",
                    },
                    form=True,
                )
                basic = base64.b64encode(
                    (STATE["client"] + ":" + STATE["secret"]).encode()
                ).decode()
                status, _ = api(
                    STATE["protocol"] + "/token",
                    {
                        "grant_type": "refresh_token",
                        "refresh_token": session["tokens"]["refresh_token"],
                    },
                    headers={"Authorization": "Basic " + basic},
                    form=True,
                )
                assert status == 400
                session.pop("tokens")
                self.reply(location=result["redirect_uri"])
            else:
                self.reply(status=404)
        except Exception as error:  # noqa: BLE001 — sanitize all fixture HTTP failures; report type only.
            STATE["failure"] = type(error).__name__
            self.reply("Fixture operation failed", status=500)


def main():
    """Run native browser journey and always remove owned resources."""
    spec = importlib.util.spec_from_file_location(
        "foundation", ROOT / "scripts/customer-foundation-smoke.py"
    )
    foundation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(foundation)
    container = os.environ.get(
        "CUSTOMER_TEST_POSTGRES_CONTAINER", "auth360-customer-completion-postgres"
    )
    db_port = int(os.environ.get("CUSTOMER_TEST_POSTGRES_PORT", "55439"))
    database = "customer_browser_fixture_" + uuid.uuid4().hex
    api_port, ui_port, rp_port, smtp_port = [foundation.free_port() for _ in range(4)]
    STATE.update(
        api=f"http://127.0.0.1:{api_port}",
        ui=f"http://127.0.0.1:{ui_port}",
        rp=f"http://127.0.0.1:{rp_port}",
        rp_port=rp_port,
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("CUSTOMER_", "OTEL_"))
    }
    env.update(
        CUSTOMER_ENVIRONMENT="local",
        CUSTOMER_PUBLIC_ORIGIN=STATE["api"],
        CUSTOMER_AUTH_UI_ORIGIN=STATE["ui"],
        CUSTOMER_DATABASE_URL=f"postgres://postgres:{urllib.parse.quote(os.environ.get('CUSTOMER_TEST_POSTGRES_PASSWORD', 'postgres'), safe='')}@127.0.0.1:{db_port}/{database}",
        CUSTOMER_BIND_ADDRESS=f"127.0.0.1:{api_port}",
        CUSTOMER_MAIL_TRANSPORT="smtp",
        CUSTOMER_SMTP_HOST="127.0.0.1",
        CUSTOMER_SMTP_PORT=str(smtp_port),
        CUSTOMER_SMTP_SECURITY="local_fixture",
        CUSTOMER_SMTP_FROM="identity@example.test",
        CUSTOMER_SIGNING_BACKEND="local_dev",
        CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER="owner@example.test",
        CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER="$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q",
        CUSTOMER_PROTOCOL_UI=STATE["ui"],
        CUSTOMER_PROTOCOL_RP=STATE["rp"],
    )
    for number, name in enumerate(
        [
            "ADMIN_SESSION_KEY",
            "USER_SESSION_KEY",
            "CHALLENGE_KEY",
            "DELIVERY_ENCRYPTION_KEY",
            "SIGNING_ENCRYPTION_KEY",
        ],
        1,
    ):
        env["CUSTOMER_" + name] = b64(bytes([number]) * 32)
    smtp = Controller(Mail(), hostname="127.0.0.1", port=smtp_port)
    servers = [
        ThreadingHTTPServer(("127.0.0.1", port), Handler) for port in [ui_port, rp_port]
    ]
    process = None
    foundation.sql(container, "postgres", f"CREATE DATABASE {database}")
    try:
        smtp.start()
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        with tempfile.TemporaryFile() as logs:
            process = subprocess.Popen(
                [ROOT / "target/debug/customer-identity-api"],
                env=env,
                stdout=logs,
                stderr=logs,
            )
            foundation.wait_ready(process, api_port)
            admin = checked(
                "/v1/admin/auth/login",
                {"identifier": "owner@example.test", "password": " correct café "},
            )["access_token"]
            checked(
                "/v1/admin/me/password",
                {
                    "current_password": " correct café ",
                    "new_password": "fixture owner password",
                },
                admin,
            )
            STATE["admin"] = checked(
                "/v1/admin/auth/login",
                {
                    "identifier": "owner@example.test",
                    "password": "fixture owner password",
                },
            )["access_token"]
            directory = checked(
                "/v1/admin/identity-directories",
                {"name": "Browser fixture"},
                STATE["admin"],
            )
            STATE.update(
                directory=directory["id"],
                issuer=directory["issuer"],
                directory_path="/v1/identity-directories/" + directory["id"],
                admin_path="/v1/admin/identity-directories/" + directory["id"],
                protocol="/directories/" + directory["id"] + "/oauth",
            )
            checked(
                STATE["admin_path"] + "/settings",
                {"expected_revision": 1, "signup_policy": "open"},
                STATE["admin"],
                "PUT",
            )
            key = checked(STATE["admin_path"] + "/signing-keys", {}, STATE["admin"])
            checked(
                STATE["admin_path"] + "/signing-keys/" + key["id"] + "/activate",
                {"expected_revision": 1},
                STATE["admin"],
            )
            client = checked(
                STATE["admin_path"] + "/clients",
                {
                    "name": "Independent RP",
                    "enabled": True,
                    "token_endpoint_auth_method": "client_secret_basic",
                    "authorization_code": True,
                    "refresh_token": True,
                    "client_credentials": False,
                    "require_pkce": True,
                    "require_dpop": False,
                    "redirect_uris": [STATE["rp"] + "/callback"],
                    "post_logout_redirect_uris": [STATE["rp"] + "/signedout"],
                    "oidc_scopes": ["openid", "email"],
                    "scope_ids": [],
                },
                STATE["admin"],
            )
            STATE["client"] = client["id"]
            STATE["secret"] = checked(
                STATE["admin_path"] + "/clients/" + client["id"] + "/secret",
                {"expected_revision": 1},
                STATE["admin"],
            )["client_secret"]
            subprocess.run(
                [
                    "vp",
                    "exec",
                    "playwright",
                    "test",
                    "--config",
                    "apps/customer-identity-api/protocol.playwright.config.ts",
                ],
                cwd=ROOT,
                env=env,
                check=True,
                timeout=120,
            )
            assert "failure" not in STATE, STATE.get("failure")
    finally:
        if process and process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        smtp.stop()
        for server in servers:
            server.shutdown()
            server.server_close()
        foundation.sql(container, "postgres", f"DROP DATABASE {database} WITH (FORCE)")


if __name__ == "__main__":
    main()
