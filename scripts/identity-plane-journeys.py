#!/usr/bin/env python3
"""Exercise management and Realm identity, scoped grants, and OAuth lifecycle.

Pass the running local API's communication log. Signing must use local_dev.
AUTH360_E2E_API_URL selects the API; optional standalone smoke uses
AUTH360_E2E_STANDALONE_API_URL. All fixtures are synthetic and uniquely named.
"""

import argparse
import base64
import importlib.util
import os
import uuid
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode

from journey_support import (
    PASSWORD,
    Client,
    Suite,
    pkce,
    query_value,
    signup,
    token_for,
)


def load_onboarding():
    path = Path(__file__).with_name("realm-oauth-onboarding-journey.py")
    spec = importlib.util.spec_from_file_location("realm_onboarding", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.onboarding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api_log", type=Path)
    args = parser.parse_args()
    suite, client = Suite(), Client()
    fixture = load_onboarding()(client, suite, args.api_log)
    auth, tenant, prefix = fixture["auth"], fixture["tenant"], fixture["prefix"]
    suite.status(
        "verification token is single-use",
        client.request("POST", "/signup/verify", {"token": fixture["signup_token"]}),
        401,
    )
    repeated = client.request(
        "POST",
        "/signup/start",
        {
            "email": fixture["email"],
            "display_name": "Again",
            "tenant_name": "Again",
            "password": PASSWORD,
        },
    )
    suite.status("repeat signup remains non-enumerating", repeated, 202)
    wrong = client.request(
        "POST",
        "/authenticate",
        {"email": fixture["email"], "password": "definitely-wrong"},
    )
    unknown = client.request(
        "POST",
        "/authenticate",
        {
            "email": f"unknown-{uuid.uuid4().hex}@example.test",
            "password": "definitely-wrong",
        },
    )
    suite.check(
        "unknown login and wrong password are indistinguishable",
        wrong.status == unknown.status == 401 and wrong.body == unknown.body,
    )
    suite.status(
        "Tenant context resolves",
        auth.request("GET", f"/tenants/{tenant}/context"),
        200,
    )
    suite.status(
        "Realm list resolves", auth.request("GET", f"/tenants/{tenant}/realms"), 200
    )
    sets = suite.status(
        "built-in resource set is listed",
        auth.request("GET", f"/tenants/{tenant}/resource-sets"),
        200,
    )
    suite.check("built-in resource set exists", any(item["built_in"] for item in sets))
    resource_set = suite.status(
        "create exact-Realm resource set",
        auth.request(
            "POST",
            f"/tenants/{tenant}/resource-sets",
            {
                "name": "Journey Realm",
                "resources": [
                    {
                        "kind": "realm",
                        "selector": "exact",
                        "realm_id": fixture["realm"]["id"],
                    }
                ],
            },
        ),
        201,
    )
    resolution = suite.status(
        "resource set resolution",
        auth.request(
            "GET", f"/tenants/{tenant}/resource-sets/{resource_set['id']}/resolution"
        ),
        200,
    )
    suite.check(
        "exact resource set never widens",
        resolution["realm_ids"] == [fixture["realm"]["id"]]
        and not resolution["widens_with_new_resources"],
    )
    built_in = next(item for item in sets if item["built_in"])
    suite.status(
        "built-in resource set immutable",
        auth.request(
            "PATCH",
            f"/tenants/{tenant}/resource-sets/{built_in['id']}",
            {"expected_revision": built_in["revision"], "name": "Renamed"},
        ),
        409,
    )
    suite.status(
        "custom role composed from held permissions",
        auth.request(
            "POST",
            f"/tenants/{tenant}/roles",
            {
                "code": "reader_" + uuid.uuid4().hex[:12],
                "name": "Reader",
                "permissions": ["client:read"],
            },
        ),
        201,
    )
    suite.status(
        "custom role cannot grant unheld platform authority",
        auth.request(
            "POST",
            f"/tenants/{tenant}/roles",
            {
                "code": "escalate_" + uuid.uuid4().hex[:12],
                "name": "Escalate",
                "permissions": ["platform:write"],
            },
        ),
        403,
        404,
    )
    invitee = f"invitee-{uuid.uuid4().hex}@example.test"
    invitation = suite.status(
        "invite a future verified User",
        auth.request(
            "POST",
            f"/tenants/{tenant}/invitations",
            {"email": invitee, "membership_role": "member"},
        ),
        201,
    )
    suite.status(
        "invitation directory",
        auth.request("GET", f"/tenants/{tenant}/invitations"),
        200,
    )
    suite.status(
        "resend pending invitation",
        auth.request(
            "POST",
            f"/tenants/{tenant}/invitations/{invitation['invitation_id']}/resend",
        ),
        200,
    )
    _, joined, _ = signup(client, suite, args.api_log, email=invitee)
    invited_auth = Client(client.base, joined["session_handle"])
    memberships = suite.status(
        "verified invitee sees both Tenants",
        invited_auth.request("GET", "/tenants"),
        200,
    )
    suite.check(
        "invitation adds membership without duplicating identity", len(memberships) >= 2
    )
    suite.status(
        "invitee switches into invited Tenant",
        invited_auth.request("POST", f"/tenants/{tenant}/select"),
        200,
    )
    slug = "engineering-" + uuid.uuid4().hex[:12]
    suite.status(
        "create Tenant Group",
        auth.request(
            "POST", f"/tenants/{tenant}/groups", {"name": "Engineering", "slug": slug}
        ),
        201,
    )
    suite.status(
        "duplicate Tenant Group slug rejected",
        auth.request(
            "POST", f"/tenants/{tenant}/groups", {"name": "Other", "slug": slug}
        ),
        400,
        409,
    )
    suite.status(
        "scoped delegation rejects missing User",
        auth.request(
            "POST",
            f"/tenants/{tenant}/role-mappings/users",
            {
                "user_id": "placeholder",
                "role_id": "rol_builtin_developer",
                "resource_set_id": resource_set["id"],
                "expected_resource_set_revision": resource_set["revision"],
            },
        ),
        404,
    )
    realm_user_email = f"realm-{uuid.uuid4().hex}@example.test"
    realm_user = suite.status(
        "create claim-required Realm User",
        auth.request(
            "POST",
            prefix + "/users",
            {"display_name": "App User", "email": realm_user_email},
        ),
        201,
    )
    recovery = auth.request("POST", f"{prefix}/users/{realm_user['id']}/recovery")
    suite.status("start Realm recovery", recovery, 200)
    suite.check("recovery response contains no token", "token" not in recovery.text)
    recovery_token = token_for(args.api_log, realm_user_email)
    suite.status(
        "Realm User chooses their own credential",
        client.request(
            "POST",
            "/realm/recovery/complete",
            {"token": recovery_token, "password": PASSWORD},
        ),
        200,
    )
    suite.status(
        "Realm credential authenticates",
        client.request(
            "POST",
            f"/realm/{fixture['realm']['id']}/authenticate",
            {"email": realm_user_email, "password": PASSWORD},
        ),
        200,
    )
    realm_group = suite.status(
        "create Realm Group",
        auth.request(
            "POST",
            prefix + "/groups",
            {"name": "Staff", "slug": "staff-" + uuid.uuid4().hex[:12]},
        ),
        201,
    )
    suite.status(
        "add Realm Group member",
        auth.request(
            "POST",
            f"{prefix}/groups/{realm_group['id']}/users",
            {"realm_user_id": realm_user["id"]},
        ),
        201,
    )
    resource = suite.status(
        "create Widgets Resource Server",
        auth.request(
            "POST",
            prefix + "/resources",
            {
                "slug": "widgets",
                "name": "Widgets",
                "audience": f"https://widgets-{realm_user['id']}.example.test",
            },
        ),
        201,
    )
    scope = suite.status(
        "create owned API scope",
        auth.request(
            "POST",
            f"{prefix}/resources/{resource['id']}/scopes",
            {"name": "read", "description": "Read widgets"},
        ),
        201,
    )
    suite.status(
        "retired Application Permission route is unavailable",
        auth.request("POST", prefix + "/permissions", {"code": "platform:write"}),
        404,
    )
    role = suite.status(
        "create application role",
        auth.request(
            "POST",
            prefix + "/roles",
            {
                "code": "widget_reader",
                "name": "Widget Reader",
                "scope_ids": [scope["id"]],
            },
        ),
        201,
    )
    suite.status(
        "grant application role through Group",
        auth.request(
            "POST",
            f"{prefix}/roles/{role['id']}/groups",
            {"realm_group_id": realm_group["id"]},
        ),
        201,
    )
    authority = suite.status(
        "resolve Group-derived application authority",
        auth.request(
            "GET", prefix + f"/effective-authority?realm_user_id={realm_user['id']}"
        ),
        200,
    )
    suite.check(
        "Group-derived API scope is explicit",
        role["code"] in authority["group_roles"]
        and any(
            item["qualified_name"] == "widgets:read" for item in authority["scopes"]
        )
        and not authority["direct_roles"],
    )
    suite.status(
        "grant direct Client access",
        auth.request(
            "POST",
            f"{prefix}/clients/{fixture['client']['id']}/access/users",
            {"realm_user_id": realm_user["id"]},
        ),
        201,
    )
    access = suite.status(
        "resolve Client access",
        auth.request(
            "GET",
            f"{prefix}/clients/{fixture['client']['id']}/access/resolution?realm_user_id={realm_user['id']}",
        ),
        200,
    )
    suite.check(
        "direct access remains distinct from Group access",
        access["direct"] and access["has_access"] and not access["via_groups"],
    )
    _, challenge = pkce()
    query = urlencode(
        {
            "response_type": "code",
            "client_id": fixture["client"]["id"],
            "redirect_uri": fixture["callback"],
            "scope": "hello:read",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    redirect = client.request(
        "GET", f"/realms/{fixture['slug']}/oauth/authorize?{query}"
    )
    interaction = query_value(redirect.headers.get("Location", ""), "interaction")
    suite.check("separate identity-plane interaction created", bool(interaction))
    suite.status(
        "unprovisioned management credential rejected by hosted Realm login",
        client.request(
            "POST",
            f"/oauth/interaction/{interaction}/login",
            {"email": invitee, "password": PASSWORD},
        ),
        401,
    )
    payload_segment = fixture["tokens"]["access_token"].split(".")[1]
    payload = base64.urlsafe_b64decode(
        payload_segment + "=" * (-len(payload_segment) % 4)
    ).decode()
    suite.check(
        "issued token has no management claims",
        "tenant" not in payload and "platform:" not in payload,
    )
    refresh = fixture["tokens"].get("refresh_token")
    suite.check("interactive Client receives refresh token", bool(refresh))
    endpoint = f"/realms/{fixture['slug']}/oauth/token"
    rotated = suite.status(
        "refresh rotation",
        client.request(
            "POST",
            endpoint,
            form={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": fixture["client"]["id"],
            },
        ),
        200,
    )
    suite.status(
        "refresh replay rejected",
        client.request(
            "POST",
            endpoint,
            form={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": fixture["client"]["id"],
            },
        ),
        400,
        401,
    )
    suite.status(
        "replayed family revokes rotated token",
        client.request(
            "POST",
            endpoint,
            form={
                "grant_type": "refresh_token",
                "refresh_token": rotated["refresh_token"],
                "client_id": fixture["client"]["id"],
            },
        ),
        400,
        401,
    )
    suite.status(
        "authorization code is single-use",
        client.request(
            "POST",
            endpoint,
            form={
                "grant_type": "authorization_code",
                "code": fixture["authorization_code"],
                "redirect_uri": fixture["callback"],
                "code_verifier": fixture["verifier"],
                "client_id": fixture["client"]["id"],
            },
        ),
        400,
        401,
    )
    suite.status(
        "discovery reflects ready issuance",
        client.request(
            "GET", f"/.well-known/oauth-authorization-server/realms/{fixture['slug']}"
        ),
        200,
    )
    suite.status(
        "Realm session cannot authorize management",
        client.request(
            "GET",
            "/tenants",
            headers={
                "Cookie": "auth360_realm_session="
                + fixture["realm_session"]["session_handle"]
            },
        ),
        401,
    )
    suite.status(
        "Realm logout ignores a management session handle",
        client.request(
            "POST", "/realm/session/logout", {"session_handle": auth.session}
        ),
        204,
    )
    suite.status(
        "Realm logout cannot revoke management session",
        auth.request("GET", "/tenants"),
        200,
    )
    suite.status(
        "unauthenticated management rejected", client.request("GET", "/tenants"), 401
    )
    suite.status(
        "forged management cookie rejected",
        client.request(
            "GET",
            "/tenants",
            headers={"Cookie": "auth360_management_session=notarealsessionhandle"},
        ),
        401,
    )
    suite.status(
        "logout",
        client.request("POST", "/session/logout", {"session_handle": auth.session}),
        200,
        204,
    )
    suite.status("revoked session rejected", auth.request("GET", "/tenants"), 401)
    suite.status(
        "logout is idempotent",
        client.request("POST", "/session/logout", {"session_handle": auth.session}),
        200,
        204,
    )
    standalone = Client(
        os.environ.get("AUTH360_E2E_STANDALONE_API_URL", "http://localhost:3011")
    )
    try:
        standalone.request("GET", "/health")
    except URLError:
        print("Standalone smoke skipped: no standalone API is running.")
    else:
        suite.status(
            "standalone readiness is mode-local",
            standalone.request("GET", "/ready"),
            200,
            503,
        )
        suite.status(
            "standalone omits Tenant routes", standalone.request("GET", "/tenants"), 404
        )
    suite.finish()


if __name__ == "__main__":
    main()
