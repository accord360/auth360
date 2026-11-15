#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["psycopg[binary]==3.2.13"]
# ///
"""Run production web browser journeys against disposable managed/standalone API databases.

Requires an existing PostgreSQL administrative connection with CREATEDB. Only
new, randomly named auth360_web_e2e_* databases are created and removed. No
customer database is migrated, seeded, or reused. Build the web app first.
"""

import argparse
import gzip
import http.client
import json
import os
import re
import runpy
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import psycopg
from journey_support import PASSWORD, ROOT, Client, Suite, signup, token_for
from psycopg import sql

REALM_ID = "rlm_web_standalone"
EMAIL = "standalone-web@example.test"


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def database_url(admin_url, name):
    parts = urlsplit(admin_url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, ""))


def environment():
    # Never inherit bootstrap credentials or retired deployment switches from a
    # developer's shell. Every fixture key is generated afresh and stays private.
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("AUTH360_") and key != "DATABASE_URL"
    }
    env.update(
        ENVIRONMENT="local",
        HOST="127.0.0.1",
        RUST_LOG="warn",
        AUTH360_SIGNING_BACKEND="local_dev",
        AUTH360_SIGNUP_ATTEMPTS_PER_HOUR="100",
    )
    for key in (
        "CLIENT_SECRET_KEY",
        "DEV_KEY_ENCRYPTION_KEY",
        "ACCOUNT_CREDENTIAL_PEPPER",
        "ACCOUNT_SESSION_KEY",
        "REALM_CREDENTIAL_PEPPER",
        "REALM_SESSION_KEY",
    ):
        env[f"AUTH360_{key}"] = secrets.token_urlsafe(32)
    return env


@contextmanager
def api_server(env, log):
    with log.open("wb") as output:
        process = subprocess.Popen(
            [str(ROOT / "target/debug/auth360-api-old")],
            cwd=ROOT,
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            client = Client(f"http://127.0.0.1:{env['PORT']}")
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(
                        "The isolated API fixture exited before becoming healthy"
                    )
                try:
                    if client.request("GET", "/health").status == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("The isolated API fixture did not become healthy")
            yield client
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def copy_management_identity(source_url, target_url, user_id):
    with psycopg.connect(source_url) as source, psycopg.connect(target_url) as target:
        for table, column in (
            ("users", "id"),
            ("user_identifiers", "user_id"),
            ("user_credentials", "user_id"),
        ):
            with source.cursor() as cursor:
                cursor.execute(
                    sql.SQL("SELECT * FROM {} WHERE {}=%s").format(
                        sql.Identifier(table), sql.Identifier(column)
                    ),
                    (user_id,),
                )
                columns = [item.name for item in cursor.description]
                for row in cursor.fetchall():
                    target.execute(
                        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                            sql.Identifier(table),
                            sql.SQL(",").join(map(sql.Identifier, columns)),
                            sql.SQL(",").join(sql.Placeholder() for _ in columns),
                        ),
                        row,
                    )


def seed_standalone(url, client, source_url, user_id):
    copy_management_identity(source_url, url, user_id)
    with psycopg.connect(url) as connection:
        connection.execute(
            "INSERT INTO realms(id,slug,name,issuer,status,security_config) "
            "VALUES(%s,'web-standalone','Standalone Web Realm',%s,'active','{}')",
            (REALM_ID, f"{client.base}/realms/web-standalone"),
        )
        connection.execute(
            "INSERT INTO user_role_mappings(id,user_id,role_id,realm_id) "
            "VALUES('urm_web_bootstrap',%s,'rol_builtin_realm_administrator',%s)",
            (user_id, REALM_ID),
        )
        connection.execute(
            "UPDATE bootstrap_state SET state='completed',deployment_mode='standalone',"
            "bootstrap_user_id=%s,completed_at=NOW() WHERE singleton=TRUE",
            (user_id,),
        )
        # Signing is a deployment prerequisite, beyond the bootstrap role's
        # authority. Use the existing signing API under a temporary fixture role.
        connection.execute(
            "INSERT INTO user_role_mappings(id,user_id,role_id,realm_id) "
            "VALUES('urm_web_key_provisioning',%s,'rol_builtin_security_administrator',%s)",
            (user_id, REALM_ID),
        )
    authenticated = client.request(
        "POST", "/authenticate", {"email": EMAIL, "password": PASSWORD}
    )
    if authenticated.status != 200:
        raise RuntimeError("Standalone fixture management authentication failed")
    administrator = Client(client.base, authenticated.json()["session_handle"])
    try:
        if (
            administrator.request("POST", f"/realm/{REALM_ID}/signing-keys").status
            != 201
        ):
            raise RuntimeError("Standalone fixture signing prerequisite failed")
    finally:
        with psycopg.connect(url) as connection:
            connection.execute(
                "DELETE FROM user_role_mappings WHERE id='urm_web_key_provisioning'"
            )


def checked(client, method, path, body=None, status=200):
    response = client.request(method, path, body)
    if response.status != status:
        raise RuntimeError(f"Fixture operation failed with HTTP {response.status}")
    return response.json() if response.body else None


def federated_account_fixtures(url, client, administrator, prefix, log):
    """Prepare passwordless session evidence; signed provider exchange is tested in Rust."""
    fixtures = {}
    realm_id = prefix.split("/")[-1]
    fixtures["AUTH360_E2E_FEDERATION_REALM"] = realm_id
    for plane in ("management", "realm"):
        for policy in ("enroll", "policy"):
            suffix = f"{plane}_{policy}"
            email = f"federation-{suffix}@example.test"
            if plane == "management":
                user_id = f"usr_federation_{suffix}"
                with psycopg.connect(url) as connection:
                    connection.execute(
                        "INSERT INTO users(id,display_name,status) VALUES(%s,'External Browser User','active')",
                        (user_id,),
                    )
                    connection.execute(
                        "INSERT INTO user_identifiers(id,user_id,kind,value,normalized_value,is_primary,verified_at) VALUES(%s,%s,'email',%s,%s,TRUE,NOW())",
                        (f"uid_{suffix}", user_id, email, email),
                    )
                    connection.execute(
                        "INSERT INTO user_credentials(id,user_id,password_hash,status) SELECT %s,%s,c.password_hash,'active' FROM user_credentials c JOIN user_identifiers i ON i.user_id=c.user_id WHERE i.normalized_value=%s AND c.status='active' LIMIT 1",
                        (f"ucr_{suffix}", user_id, EMAIL),
                    )
                signed = checked(
                    client,
                    "POST",
                    "/authenticate",
                    {"email": email, "password": PASSWORD},
                )
            else:
                user = checked(
                    administrator,
                    "POST",
                    f"{prefix}/users",
                    {"display_name": "External Realm Browser User", "email": email},
                    201,
                )
                user_id = user["id"]
                checked(
                    client,
                    "POST",
                    "/realm/recovery/complete",
                    {"token": token_for(log, email), "password": PASSWORD},
                )
                signed = checked(
                    client,
                    "POST",
                    f"/realm/{realm_id}/authenticate",
                    {"email": email, "password": PASSWORD},
                )
            with psycopg.connect(url) as connection:
                provider = f"idp_{suffix}"
                link = f"ext_{suffix}"
                if plane == "management":
                    connection.execute(
                        "INSERT INTO management_login_providers(id,name,kind,issuer,client_id,enabled) VALUES(%s,'Browser Fixture','custom','https://provider.example','fixture',TRUE)",
                        (provider,),
                    )
                    connection.execute(
                        "INSERT INTO management_external_identities(id,user_id,provider_id,issuer,subject) VALUES(%s,%s,%s,'https://provider.example',%s)",
                        (link, user_id, provider, suffix),
                    )
                    connection.execute(
                        "UPDATE user_sessions SET authentication_method='oidc',external_identity_id=%s,amr=ARRAY['oidc'] WHERE user_id=%s",
                        (link, user_id),
                    )
                    connection.execute(
                        "DELETE FROM user_credentials WHERE user_id=%s", (user_id,)
                    )
                    connection.execute(
                        "UPDATE users SET local_password_allowed=%s WHERE id=%s",
                        (policy == "enroll", user_id),
                    )
                else:
                    connection.execute(
                        "INSERT INTO realm_login_providers(id,realm_id,name,kind,issuer,client_id,enabled) VALUES(%s,%s,'Browser Fixture','custom','https://provider.example','fixture',TRUE)",
                        (provider, realm_id),
                    )
                    connection.execute(
                        "INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES(%s,%s,%s,%s,'https://provider.example',%s)",
                        (link, realm_id, user_id, provider, suffix),
                    )
                    connection.execute(
                        "UPDATE realm_user_sessions SET authentication_method='oidc',external_identity_id=%s,amr=ARRAY['oidc'] WHERE realm_id=%s AND realm_user_id=%s",
                        (link, realm_id, user_id),
                    )
                    connection.execute(
                        "DELETE FROM realm_user_credentials WHERE realm_id=%s AND realm_user_id=%s",
                        (realm_id, user_id),
                    )
                    connection.execute(
                        "UPDATE realm_users SET local_password_allowed=%s WHERE realm_id=%s AND id=%s",
                        (policy == "enroll", realm_id, user_id),
                    )
            fixtures[f"AUTH360_E2E_{suffix.upper()}_SESSION"] = signed["session_handle"]
    return fixtures


def link_and_session_fixtures(mode, url, client, log, identity=None):
    """Create real API handles, expiring only rows in this disposable database."""
    authentication = checked(
        client, "POST", "/authenticate", {"email": EMAIL, "password": PASSWORD}
    )
    administrator = Client(client.base, authentication["session_handle"])
    if mode == "managed":
        realm = checked(
            administrator,
            "POST",
            f"/tenants/{identity['tenant_id']}/realms",
            {"name": "Link Fixture Realm", "slug": "link-fixture"},
            201,
        )
        prefix = f"/tenants/{identity['tenant_id']}/realms/{realm['id']}"
    else:
        prefix = f"/realm/{REALM_ID}"
    fixtures = {
        "AUTH360_E2E_PROVIDER_ADMIN_SESSION": authentication["session_handle"],
        "AUTH360_E2E_PROVIDER_BASE": f"{prefix}/login-providers",
    }
    for label in ("valid", "expired"):
        email = f"{label}-recovery-{uuid.uuid4().hex}@example.test"
        user = checked(
            administrator,
            "POST",
            f"{prefix}/users",
            {"display_name": f"{label.title()} Link Fixture", "email": email},
            201,
        )
        fixtures[f"AUTH360_E2E_{label.upper()}_RECOVERY_TOKEN"] = token_for(log, email)
        if label == "expired":
            with psycopg.connect(url) as connection:
                connection.execute(
                    "UPDATE realm_credential_recoveries SET expires_at=NOW()-INTERVAL '1 second' WHERE realm_user_id=%s",
                    (user["id"],),
                )
    if mode == "managed":
        for label in ("valid", "expired"):
            email = f"{label}-signup-{uuid.uuid4().hex}@example.test"
            checked(
                client,
                "POST",
                "/signup/start",
                {
                    "email": email,
                    "display_name": "Existing Link User",
                    "tenant_name": "Existing Link Tenant",
                    "password": PASSWORD,
                },
                202,
            )
            fixtures[f"AUTH360_E2E_{label.upper()}_SIGNUP_TOKEN"] = token_for(
                log, email
            )
            if label == "expired":
                with psycopg.connect(url) as connection:
                    connection.execute(
                        "UPDATE pending_user_signups SET expires_at=NOW()-INTERVAL '1 second' WHERE normalized_email=%s",
                        (email,),
                    )
    for label in ("expired", "revoked"):
        session = checked(
            client, "POST", "/authenticate", {"email": EMAIL, "password": PASSWORD}
        )["session_handle"]
        if label == "expired":
            context = checked(
                client, "POST", "/session/resolve", {"session_handle": session}
            )
            with psycopg.connect(url) as connection:
                connection.execute(
                    "UPDATE user_sessions SET expires_at=NOW()-INTERVAL '1 second' WHERE id=%s",
                    (context["session_id"],),
                )
        else:
            checked(client, "POST", "/session/logout", {"session_handle": session}, 204)
        fixtures[f"AUTH360_E2E_{label.upper()}_MANAGEMENT_SESSION"] = session
    fixtures.update(federated_account_fixtures(url, client, administrator, prefix, log))
    return fixtures


def browser_checks(mode, env, api_url, log, web_origin, fixtures, unavailable=False):
    canaries = [
        value
        for key, value in env.items()
        if key.startswith("AUTH360_") and any(word in key for word in ("KEY", "PEPPER"))
    ]
    browser_env = {
        **env,
        "API_URL": api_url,
        "AUTH360_UI_ACCESS_MODE": "management" if mode == "managed" else "standalone",
        "AUTH360_UI_SECURE_COOKIES": "false",
        "AUTH360_E2E_API_LOG": str(log),
        "WEB_TEST_URL": web_origin,
        "WEB_TEST_MODE": "management" if mode == "managed" else "standalone",
        "AUTH360_E2E_SECRET_CANARIES": json.dumps(canaries),
        **fixtures,
    }
    if mode == "standalone":
        browser_env.update(
            AUTH360_UI_STANDALONE_REALM_ID=REALM_ID,
            AUTH360_E2E_STANDALONE_EMAIL=EMAIL,
            AUTH360_E2E_STANDALONE_PASSWORD=PASSWORD,
        )
    if unavailable:
        browser_env.update(
            API_URL=f"http://127.0.0.1:{available_port()}",
            WEB_TEST_API_UNAVAILABLE="true",
        )
    result = subprocess.run(
        [
            "vp",
            "run",
            "--filter",
            "@auth360/web-old",
            "test:e2e",
            *(["--grep", "unavailable upstream stays bounded"] if unavailable else []),
        ],
        cwd=ROOT,
        env=browser_env,
        capture_output=True,
        text=True,
        check=False,
    )
    captured = result.stdout + result.stderr
    if any(value in captured or value in log.read_text() for value in canaries):
        raise RuntimeError("A server-only canary appeared in captured diagnostics")
    print(captured, end="", flush=True)
    result.check_returncode()
    if not unavailable:
        parity = json.loads((ROOT / "docs/migrations/ui-parity.json").read_text())[
            "pages"
        ]
        directory = (
            ROOT
            / "apps/auth360-web-old/test-results"
            / ("management" if mode == "managed" else "standalone")
        )
        visited = set()
        for path in directory.rglob("visited-routes.json"):
            visited.update(json.loads(path.read_text()))
        missing = []
        for row in parity:
            if row["mode"] not in ("both", mode):
                continue
            pattern = re.sub(
                r":[a-z_]+", "[^/]+", row["replacement"].replace(":..segments", ".+")
            )
            if not any(re.fullmatch(pattern, path) for path in visited):
                missing.append(row["replacement"])
        if missing:
            raise RuntimeError(
                f"Browser parity routes not visited in {mode}: {', '.join(missing)}"
            )
        print(
            f"PASS: {mode} browser navigation covers every applicable parity route",
            flush=True,
        )
        browser_checks(mode, env, api_url, log, web_origin, fixtures, unavailable=True)


def build_secret_checks():
    canary = "synthetic-server-only-" + secrets.token_hex(24)
    env = {
        **os.environ,
        "AUTH360_CLIENT_SECRET_KEY": canary,
        "AUTH360_ACCOUNT_SESSION_KEY": canary,
    }
    subprocess.run(
        ["vp", "run", "--filter", "@auth360/web-old", "build"],
        cwd=ROOT,
        env=env,
        check=True,
    )
    public = ROOT / "apps/auth360-web-old/.output/public"
    if not public.is_dir():
        raise RuntimeError("Production browser assets are missing")
    count = 0
    for path in public.rglob("*"):
        if not path.is_file():
            continue
        body = path.read_bytes()
        if path.suffix == ".gz":
            body = gzip.decompress(body)
        if canary.encode() in body:
            raise RuntimeError(
                "Server-only canary appeared in published browser assets/maps"
            )
        count += 1
    print(
        f"Server-only build canary absent from {count} published files/maps.",
        flush=True,
    )


def rollback_checks(mode, env, client, log, web_origin, identity):
    runtime = runpy.run_path(str(ROOT / "scripts/web-runtime-checks.py"))
    destination = [0]

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def forward(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            connection = http.client.HTTPConnection(
                "127.0.0.1", destination[0], timeout=15
            )
            try:
                connection.request(self.command, self.path, body, dict(self.headers))
                response = connection.getresponse()
                payload = response.read()
                self.send_response(response.status)
                for name, value in response.getheaders():
                    if name.lower() not in {
                        "connection",
                        "transfer-encoding",
                        "content-length",
                    }:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            finally:
                connection.close()

    proxy = ThreadingHTTPServer(("127.0.0.1", urlsplit(web_origin).port), Proxy)
    worker = threading.Thread(target=proxy.serve_forever, daemon=True)
    worker.start()
    values = {
        "ENVIRONMENT": "local",
        "API_URL": f"http://host.docker.internal:{urlsplit(client.base).port}",
        "AUTH360_UI_ACCESS_MODE": "management" if mode == "managed" else "standalone",
        "AUTH360_UI_SECURE_COOKIES": "false",
        "AUTH360_PUBLIC_UI_ORIGIN": web_origin,
    }
    if mode == "standalone":
        values["AUTH360_UI_STANDALONE_REALM_ID"] = REALM_ID
    try:
        with (
            runtime["image"]("auth360-web-migration-check:latest", values) as (
                _,
                start_port,
            ),
            runtime["image"]("auth360-dioxus-rollback-check:latest", values) as (
                _,
                legacy_port,
            ),
        ):
            # Both native login implementations issue the same API-owned session.
            # A fixed proxy target changes only at an explicit rollback boundary.
            for source, target in (
                (legacy_port, start_port),
                (start_port, legacy_port),
            ):
                destination[0] = source
                browser = Client(web_origin, accept="text/html")
                login = browser.request(
                    "POST",
                    "/auth/authenticate",
                    form={"email": EMAIL, "password": PASSWORD},
                    headers={"Origin": web_origin},
                )
                assert login.status == 303
                cookies = SimpleCookie()
                for value in login.headers.get_all("Set-Cookie", []):
                    cookies.load(value)
                browser.session = cookies["auth360_management_session"].value
                for port in (source, target, source):
                    destination[0] = port
                    rendered = browser.request("GET", "/console")
                    assert rendered.status == 200 and EMAIL in rendered.text
                    assert browser.session not in rendered.text
                checked(
                    client,
                    "POST",
                    "/session/logout",
                    {"session_handle": browser.session},
                    204,
                )
            management_session = checked(
                client, "POST", "/authenticate", {"email": EMAIL, "password": PASSWORD}
            )["session_handle"]
            authenticated = Client(client.base, management_session)
            if mode == "managed":
                realm = checked(
                    authenticated,
                    "POST",
                    f"/tenants/{identity['tenant_id']}/realms",
                    {
                        "name": "Rollback Recovery Realm",
                        "slug": f"rollback-{uuid.uuid4().hex[:12]}",
                    },
                    201,
                )
                prefix = f"/tenants/{identity['tenant_id']}/realms/{realm['id']}"
            else:
                prefix = f"/realm/{REALM_ID}"
            email = f"rollback-recovery-{uuid.uuid4().hex}@example.test"
            checked(
                authenticated,
                "POST",
                prefix + "/users",
                {"display_name": "Rollback Recovery User", "email": email},
                201,
            )
            token = token_for(log, email)
            for port in (legacy_port, start_port, legacy_port):
                destination[0] = port
                recovery = Client(web_origin, accept="text/html").request(
                    "GET", f"/recover?token={token}"
                )
                assert recovery.status == 200 and 'action="/recover"' in recovery.text
                assert 'type="module"' not in recovery.text
            print(
                f"PASS: {mode} fixed-origin Start/Dioxus traffic rollback, both session directions, and existing recovery links",
                flush=True,
            )
    finally:
        proxy.shutdown()
        proxy.server_close()
        worker.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    parser.add_argument(
        "--mode", choices=("managed", "standalone", "both"), default="both"
    )
    parser.add_argument("--verify-build-secrets", action="store_true")
    parser.add_argument(
        "--verify-rollback",
        action="store_true",
        help="Requires the retained Dioxus and Start check images",
    )
    args = parser.parse_args()
    if not args.database_url:
        parser.error(
            "--database-url or DATABASE_URL must name a PostgreSQL administrative database"
        )
    if args.verify_build_secrets:
        build_secret_checks()
    subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "-p",
            "auth360-api-old",
            "--bin",
            "auth360-api-old",
        ],
        cwd=ROOT,
        check=True,
    )
    names = [
        f"auth360_web_e2e_{uuid.uuid4().hex}_{mode}"
        for mode in ("managed", "standalone")
    ]
    urls = [database_url(args.database_url, name) for name in names]
    created = []
    with psycopg.connect(args.database_url, autocommit=True) as admin:
        try:
            for name in names:
                admin.execute(
                    sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name))
                )
                created.append(name)
            base_env = environment()
            with tempfile.TemporaryDirectory(prefix="auth360-web-e2e-") as directory:
                temporary = Path(directory)
                api_port, web_port = available_port(), available_port()
                managed_origin = f"http://127.0.0.1:{web_port}"
                managed_env = {
                    **base_env,
                    "DATABASE_URL": urls[0],
                    "PORT": str(api_port),
                    "AUTH360_DEPLOYMENT_MODE": "managed",
                    "AUTH360_PUBLIC_UI_ORIGIN": managed_origin,
                    "AUTH360_PUBLIC_PROTOCOL_ORIGIN": f"http://127.0.0.1:{api_port}",
                }
                managed_log = temporary / "managed-api.log"
                with api_server(managed_env, managed_log) as managed:
                    suite = Suite()
                    _, identity, _ = signup(managed, suite, managed_log, email=EMAIL)
                    if args.mode in ("managed", "both"):
                        browser_checks(
                            "managed",
                            managed_env,
                            managed.base,
                            managed_log,
                            managed_origin,
                            link_and_session_fixtures(
                                "managed", urls[0], managed, managed_log, identity
                            ),
                        )
                        if args.verify_rollback:
                            rollback_checks(
                                "managed",
                                managed_env,
                                managed,
                                managed_log,
                                managed_origin,
                                identity,
                            )
                    if args.mode in ("standalone", "both"):
                        api_port, web_port = available_port(), available_port()
                        standalone_origin = f"http://127.0.0.1:{web_port}"
                        standalone_env = {
                            **base_env,
                            "DATABASE_URL": urls[1],
                            "PORT": str(api_port),
                            "AUTH360_DEPLOYMENT_MODE": "standalone",
                            "AUTH360_STANDALONE_REALM_SLUG": "web-standalone",
                            "AUTH360_PUBLIC_UI_ORIGIN": standalone_origin,
                            "AUTH360_PUBLIC_PROTOCOL_ORIGIN": f"http://127.0.0.1:{api_port}",
                        }
                        standalone_log = temporary / "standalone-api.log"
                        with api_server(standalone_env, standalone_log) as standalone:
                            seed_standalone(
                                urls[1], standalone, urls[0], identity["user_id"]
                            )
                            browser_checks(
                                "standalone",
                                standalone_env,
                                standalone.base,
                                standalone_log,
                                standalone_origin,
                                link_and_session_fixtures(
                                    "standalone", urls[1], standalone, standalone_log
                                ),
                            )
                            if args.verify_rollback:
                                rollback_checks(
                                    "standalone",
                                    standalone_env,
                                    standalone,
                                    standalone_log,
                                    standalone_origin,
                                    identity,
                                )
        finally:
            for name in reversed(created):
                admin.execute(
                    sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                        sql.Identifier(name)
                    )
                )


if __name__ == "__main__":
    main()
