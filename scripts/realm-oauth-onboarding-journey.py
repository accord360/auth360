#!/usr/bin/env python3
"""Verify Realm onboarding, PKCE, machine tokens, and the protected example API.

Requires the running API's local communication log and SIGNING_BACKEND=local_dev.
Uses the public administration API for key activation; no database seeding.
"""

import argparse
import os
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode

from journey_support import (
    PASSWORD,
    ROOT,
    Client,
    Suite,
    basic,
    pkce,
    query_value,
    signup,
    token_for,
)


def onboarding(client, suite, log):
    email, identity, signup_token = signup(client, suite, log, "onboarding")
    login = suite.status(
        "management login",
        client.request("POST", "/authenticate", {"email": email, "password": PASSWORD}),
        200,
    )
    auth = Client(client.base, login["session_handle"])
    tenant = identity["tenant_id"]
    suite.status(
        "select Tenant", auth.request("POST", f"/tenants/{tenant}/select"), 200
    )
    slug = "finsnap-dev-" + uuid.uuid4().hex[:12]
    realm = suite.status(
        "create Realm",
        auth.request(
            "POST", f"/tenants/{tenant}/realms", {"name": "Finsnap Dev", "slug": slug}
        ),
        201,
    )
    prefix = f"/tenants/{tenant}/realms/{realm['id']}"
    suite.status(
        "read onboarding checklist", auth.request("GET", prefix + "/onboarding"), 200
    )
    suite.status(
        "activate signing key", auth.request("POST", prefix + "/signing-keys"), 201
    )
    audience = f"https://hello-{uuid.uuid4().hex}.example.test"
    resource = suite.status(
        "create Resource Server",
        auth.request(
            "POST",
            prefix + "/resources",
            {
                "name": "Hello API",
                "slug": "hello",
                "audience": audience,
                "require_dpop": False,
            },
        ),
        201,
    )
    scope = suite.status(
        "create scope",
        auth.request(
            "POST",
            f"{prefix}/resources/{resource['id']}/scopes",
            {"name": "read", "description": "Read hello"},
        ),
        201,
    )
    resources = suite.status(
        "read Resource Server details", auth.request("GET", prefix + "/resources"), 200
    )
    suite.check(
        "scope appears on Resource Server",
        any(
            item["id"] == resource["id"]
            and any(s["qualified_name"] == "hello:read" for s in item["scopes"])
            for item in resources
        ),
    )
    callback = "http://127.0.0.1:4321/callback"
    native = suite.status(
        "create native Client",
        auth.request(
            "POST",
            prefix + "/oauth-clients",
            {
                "name": "Finsnap Native",
                "application_type": "native",
                "callback_uri": callback,
            },
        ),
        201,
    )
    machine = suite.status(
        "create machine Client",
        auth.request(
            "POST",
            prefix + "/oauth-clients",
            {"name": "Finsnap Service", "application_type": "machine_to_machine"},
        ),
        201,
    )
    credential = suite.status(
        "create one-time machine credential",
        auth.request(
            "POST",
            f"{prefix}/oauth-clients/{machine['id']}/credentials",
            {"expires_at": None},
        ),
        201,
    )
    for application in (native, machine):
        suite.status(
            "grant Client scope",
            auth.request(
                "POST",
                f"{prefix}/oauth-clients/{application['id']}/scopes/{scope['id']}",
            ),
            201,
        )
    clients = suite.status(
        "read Client detail projections",
        auth.request("GET", prefix + "/oauth-clients"),
        200,
    )
    suite.check(
        "scope appears on both Clients",
        all(
            any(
                item["id"] == application["id"]
                and any(
                    grant["scope_id"] == scope["id"] for grant in item["allowed_scopes"]
                )
                for item in clients
            )
            for application in (native, machine)
        ),
    )
    provisioned_response = auth.request(
        "POST", prefix + "/provision-management-user", {"user_id": identity["user_id"]}
    )
    provisioned = suite.status(
        "provision distinct Realm User", provisioned_response, 201
    )
    suite.check(
        "provisioning response contains no token",
        "token" not in provisioned_response.text,
    )
    recovery = token_for(log, email)
    suite.status(
        "activate Realm credential",
        client.request(
            "POST",
            "/realm/recovery/complete",
            {"token": recovery, "password": PASSWORD},
        ),
        200,
    )
    realm_session = suite.status(
        "authenticate Realm User",
        client.request(
            "POST",
            f"/realm/{realm['id']}/authenticate",
            {"email": email, "password": PASSWORD},
        ),
        200,
    )
    role = suite.status(
        "create API entitlement Role",
        auth.request(
            "POST",
            prefix + "/roles",
            {
                "code": "hello_reader",
                "name": "Hello Reader",
                "scope_ids": [scope["id"]],
            },
        ),
        201,
    )
    suite.status(
        "grant User API entitlement",
        auth.request(
            "POST",
            f"{prefix}/roles/{role['id']}/users",
            {"realm_user_id": provisioned["id"]},
        ),
        201,
    )
    suite.status(
        "grant Client access",
        auth.request(
            "POST",
            f"{prefix}/clients/{native['id']}/access/users",
            {"realm_user_id": provisioned["id"]},
        ),
        201,
    )
    verifier, challenge = pkce()
    query = urlencode(
        {
            "response_type": "code",
            "client_id": native["id"],
            "redirect_uri": callback,
            "scope": "hello:read",
            "state": "synthetic-state",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    authorization = client.request("GET", f"/realms/{slug}/oauth/authorize?{query}")
    suite.check(
        "authorization redirects to a bound interaction",
        authorization.status in (302, 303, 307),
    )
    interaction = query_value(authorization.headers.get("Location", ""), "interaction")
    suite.check("interaction handle is present", bool(interaction))
    view = client.request("GET", f"/oauth/interaction/{interaction}")
    suite.status("interaction view is display-safe", view, 200)
    suite.check(
        "interaction view excludes credentials and sessions",
        PASSWORD not in view.text
        and login["session_handle"] not in view.text
        and credential["secret"] not in view.text,
    )
    suite.status(
        "hosted login",
        client.request(
            "POST",
            f"/oauth/interaction/{interaction}/login",
            {"email": email, "password": PASSWORD},
        ),
        200,
    )
    consent = suite.status(
        "approve consent",
        client.request(
            "POST", f"/oauth/interaction/{interaction}/consent", {"approve": True}
        ),
        200,
    )
    code = query_value(consent["redirect_to"], "code")
    tokens = suite.status(
        "authorization-code and PKCE exchange",
        client.request(
            "POST",
            f"/realms/{slug}/oauth/token",
            form={
                "grant_type": "authorization_code",
                "client_id": native["id"],
                "code": code,
                "redirect_uri": callback,
                "code_verifier": verifier,
            },
        ),
        200,
    )
    machine_tokens = suite.status(
        "client-credentials exchange",
        client.request(
            "POST",
            f"/realms/{slug}/oauth/token",
            form={"grant_type": "client_credentials", "scope": "hello:read"},
            headers=basic(machine["id"], credential["secret"]),
        ),
        200,
    )
    for label, value in (
        ("machine secret", credential["secret"]),
        ("interactive access token", tokens["access_token"]),
        ("machine access token", machine_tokens["access_token"]),
    ):
        suite.check(
            f"{label} absent from API log",
            bool(value) and value not in Path(log).read_text(),
        )
    return {
        "auth": auth,
        "email": email,
        "identity": identity,
        "signup_token": signup_token,
        "realm_session": realm_session,
        "authorization_code": code,
        "verifier": verifier,
        "callback": callback,
        "tenant": tenant,
        "realm": realm,
        "slug": slug,
        "prefix": prefix,
        "realm_user": provisioned,
        "client": native,
        "machine": machine,
        "credential": credential,
        "tokens": tokens,
        "machine_tokens": machine_tokens,
        "audience": audience,
    }


def protected_resource(client, suite, fixture):
    environment = dict(
        os.environ,
        AUTH360_ISSUER=f"{client.base}/realms/{fixture['slug']}",
        AUTH360_AUDIENCE=fixture["audience"],
        AUTH360_REQUIRED_SCOPE="hello:read",
        HELLO_SERVER_ADDR="127.0.0.1:4111",
    )
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(
            ["cargo", "run", "--quiet", "-p", "auth360-hello-resource-server"],
            cwd=ROOT,
            env=environment,
            stdout=log,
            stderr=log,
        )
        try:
            hello = Client("http://127.0.0.1:4111")
            deadline = time.monotonic() + 60
            while True:
                try:
                    hello.request("GET", "/hello/probe")
                    break
                except URLError:
                    if time.monotonic() > deadline or process.poll() is not None:
                        raise RuntimeError(
                            "Example resource server did not start; check its configuration."
                        )
                    time.sleep(0.25)
            suite.status(
                "protected resource accepts issued machine token",
                hello.request(
                    "GET",
                    "/hello/FinsnapDev",
                    headers={
                        "Authorization": "Bearer "
                        + fixture["machine_tokens"]["access_token"]
                    },
                ),
                200,
            )
            suite.status(
                "protected resource rejects missing token",
                hello.request("GET", "/hello/FinsnapDev"),
                401,
            )
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api_log", type=Path)
    args = parser.parse_args()
    suite, client = Suite(), Client()
    fixture = onboarding(client, suite, args.api_log)
    protected_resource(client, suite, fixture)
    suite.finish()


if __name__ == "__main__":
    main()
