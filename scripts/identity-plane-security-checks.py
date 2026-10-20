#!/usr/bin/env python3
"""Check repository secrets, enumeration resistance, session/CSRF and Tenant isolation.

Pass a local API communication log. AUTH360_E2E_API_URL defaults to port 3001;
AUTH360_E2E_BASE_URL defaults to the replacement SSR UI on port 3002.
Only synthetic fixtures are created; response bodies and secrets are never printed.
"""

import argparse
import os
import re
import subprocess
import uuid
from pathlib import Path
from urllib.parse import quote

from journey_support import ROOT, PASSWORD, Client, Suite, signup


def repository_checks(suite):
    paths = (
        subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            cwd=ROOT,
        )
        .decode()
        .split("\0")
    )
    files = [
        (path, (ROOT / path).read_text(errors="replace"))
        for path in paths
        if path and (ROOT / path).is_file()
    ]
    suite.check(
        "no .env committed", not any(Path(path).name == ".env" for path, _ in files)
    )
    private_key = re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")
    suite.check(
        "no private keys tracked",
        not any(private_key.search(body) for _, body in files),
    )
    key = re.compile(
        r"AUTH360_(?:DEV_KEY_ENCRYPTION_KEY|CLIENT_SECRET_KEY|ACCOUNT_CREDENTIAL_PEPPER|ACCOUNT_SESSION_KEY|REALM_CREDENTIAL_PEPPER|REALM_SESSION_KEY|BOOTSTRAP_ADMIN_PASSWORD_VERIFIER)=[A-Za-z0-9$./_-]{20,}"
    )
    suite.check(
        "no key/pepper assignments outside local examples",
        not any(
            key.search(body)
            for path, body in files
            if ".env.example" not in path and "docker-compose" not in path
        ),
    )
    issued_secret = re.compile(r"\b(?:vfy|aix|azc|rt)\.[A-Za-z0-9_-]{24,}")
    suite.check(
        "no issued link/interaction/token handles tracked",
        not any(issued_secret.search(body) for _, body in files),
    )


def run_checks(client, ui, suite, log):
    email, identity, token = signup(client, suite, log, "security")
    auth = Client(client.base, identity["session_handle"])
    body = {
        "email": email,
        "display_name": "Security",
        "tenant_name": "Security Tenant",
        "password": PASSWORD,
    }
    repeated = client.request("POST", "/signup/start", body)
    fresh = client.request(
        "POST",
        "/signup/start",
        {**body, "email": f"fresh-{uuid.uuid4().hex}@example.test"},
    )
    suite.check(
        "existing and fresh signup are identical",
        repeated.status == fresh.status == 202 and repeated.body == fresh.body,
    )
    wrong = client.request(
        "POST", "/authenticate", {"email": email, "password": "definitely-wrong"}
    )
    unknown = client.request(
        "POST",
        "/authenticate",
        {
            "email": f"ghost-{uuid.uuid4().hex}@example.test",
            "password": "definitely-wrong",
        },
    )
    suite.check(
        "unknown and wrong management credentials are identical",
        wrong.status == unknown.status == 401 and wrong.body == unknown.body,
    )
    realm_path = "/realm/rlm_does_not_exist/authenticate"
    missing = client.request(
        "POST", realm_path, {"email": "ghost@example.test", "password": "x"}
    )
    management = client.request(
        "POST", realm_path, {"email": email, "password": PASSWORD}
    )
    suite.check(
        "unknown Realm and management credential are indistinguishable",
        missing.status == management.status == 401 and missing.body == management.body,
    )
    suite.status(
        "verification replay rejected",
        client.request("POST", "/signup/verify", {"token": token}),
        401,
    )
    suite.status(
        "revoke management session",
        client.request("POST", "/session/logout", {"session_handle": auth.session}),
        200,
        204,
    )
    suite.status("revoked session rejected", auth.request("GET", "/tenants"), 401)
    forged = "A" * 32
    suite.status(
        "forged management cookie rejected",
        client.request(
            "GET",
            "/tenants",
            headers={"Cookie": f"auth360_management_session={forged}"},
        ),
        401,
    )
    suite.status(
        "Realm cookie cannot authorize management",
        client.request(
            "GET", "/tenants", headers={"Cookie": f"auth360_realm_session={forged}"}
        ),
        401,
    )
    for headers in (
        {"Origin": "https://attacker.example", "Sec-Fetch-Site": "cross-site"},
        {"Origin": "https://attacker.example"},
    ):
        suite.status(
            "cross-origin BFF mutation refused",
            ui.request(
                "POST",
                "/auth/authenticate",
                form={"email": "a@b.c", "password": "x"},
                headers=headers,
            ),
            403,
        )
    secret_shape = re.compile(
        r"(?:vfy|aix|azc)\.[A-Za-z0-9_-]{16}|client_secret|password_hash|auth360_(?:management|realm)_session="
    )
    for path in ("/", "/login", "/register"):
        page = ui.request("GET", path)
        suite.check(f"SSR {path} loads", page.status == 200)
        suite.check(
            f"SSR {path} excludes secret material",
            not secret_shape.search(page.text) and PASSWORD not in page.text,
        )
    spent = ui.request("GET", f"/signup?token={quote(token)}")
    suite.check("spent verification link does not echo token", token not in spent.text)
    login = ui.request("GET", "/login")
    suite.check(
        "security headers present",
        all(
            login.headers.get(name)
            for name in (
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
            )
        ),
    )
    suite.check(
        "login responses are no-store", login.headers.get("Cache-Control") == "no-store"
    )
    _, foreign, _ = signup(client, suite, log, "security-foreign")
    foreign_auth = Client(client.base, foreign["session_handle"])
    tenant = foreign["tenant_id"]
    prefix = f"/tenants/{tenant}"
    group = suite.status(
        "create foreign Tenant Group fixture",
        foreign_auth.request(
            "POST",
            prefix + "/groups",
            {"name": "Private", "slug": "private-" + uuid.uuid4().hex[:12]},
        ),
        201,
    )
    live = suite.status(
        "obtain live session for isolation checks",
        client.request("POST", "/authenticate", {"email": email, "password": PASSWORD}),
        200,
    )
    own_auth = Client(client.base, live["session_handle"])
    suite.status(
        "live foreign caller cannot list Groups",
        own_auth.request("GET", prefix + "/groups"),
        404,
    )
    denied = own_auth.request("GET", f"{prefix}/groups/{group['id']}")
    suite.status("foreign Group does not resolve", denied, 404)
    suite.check(
        "foreign denials disclose no identifiers",
        group["id"] not in denied.text and tenant not in denied.text,
    )
    suite.status(
        "unauthenticated Tenant access refused",
        client.request("GET", prefix + "/groups"),
        401,
    )
    suite.status(
        "forged Tenant cookie refused",
        client.request(
            "GET",
            prefix + "/groups",
            headers={"Cookie": f"auth360_management_session={forged}"},
        ),
        401,
    )
    code = "escalate_" + uuid.uuid4().hex[:12]
    refusal = foreign_auth.request(
        "POST",
        prefix + "/roles",
        {"code": code, "name": "Escalate", "permissions": ["platform:write"]},
    )
    suite.status("custom role cannot grant missing authority", refusal, 403, 404)
    suite.check(
        "role refusal names no missing authority",
        not re.search(r"platform|permission_code|client:read", refusal.text, re.I),
    )
    roles = foreign_auth.request("GET", prefix + "/roles")
    suite.check(
        "refused role not persisted", roles.status == 200 and code not in roles.text
    )
    suite.status(
        "foreign resource sets not listed",
        own_auth.request("GET", prefix + "/resource-sets"),
        404,
    )
    sets = suite.status(
        "read built-in resource set",
        foreign_auth.request("GET", prefix + "/resource-sets"),
        200,
    )
    built_in = next(item for item in sets if item["built_in"])
    suite.status(
        "built-in resource set immutable",
        foreign_auth.request(
            "PATCH",
            f"{prefix}/resource-sets/{built_in['id']}",
            {"expected_revision": built_in["revision"], "name": "Widened"},
        ),
        409,
    )
    suite.status(
        "unauthenticated resource sets refused",
        client.request("GET", prefix + "/resource-sets"),
        401,
    )
    suite.status(
        "missing Realm rejects management permission code",
        foreign_auth.request(
            "POST",
            prefix + "/realms/rlm_does_not_exist/permissions",
            {"code": "platform:write", "description": "nope"},
        ),
        400,
        404,
        422,
    )
    suite.status(
        "Bearer cannot replace management cookie",
        client.request(
            "GET",
            "/tenants",
            headers={"Authorization": "Bearer notarealsessionhandle000000"},
        ),
        401,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api_log", type=Path)
    args = parser.parse_args()
    suite = Suite()
    repository_checks(suite)
    run_checks(
        Client(),
        Client(
            os.environ.get("AUTH360_E2E_BASE_URL", "http://localhost:3002"),
            accept="text/html",
        ),
        suite,
        args.api_log,
    )
    suite.finish()


if __name__ == "__main__":
    main()
