"""Resumable platform issuer bootstrap through Customer Identity administration APIs."""

import fcntl
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(os.environ.get("AUTH360_BOOTSTRAP_STATE_DIRECTORY", "/secrets"))
API = os.environ.get("AUTH360_BOOTSTRAP_API_ORIGIN", "http://platform-auth-api:3002")
PUBLIC_API = os.environ.get("AUTH360_BOOTSTRAP_PUBLIC_API_ORIGIN")
UI = os.environ.get("AUTH360_BOOTSTRAP_UI_ORIGIN", "http://localhost:3000")
IDENTIFIER = os.environ.get(
    "AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER", "operator@auth360.local"
)
SIGNING_REFERENCE = os.environ.get("AUTH360_BOOTSTRAP_SIGNING_REFERENCE")
KUBERNETES = os.environ.get("AUTH360_BOOTSTRAP_STORE") == "kubernetes"
if KUBERNETES:
    from state import KubernetesState

    STORE = KubernetesState()
    if (
        not PUBLIC_API
        or not SIGNING_REFERENCE
        or urlsplit(UI).scheme != "https"
        or urlsplit(PUBLIC_API).scheme != "https"
    ):
        raise SystemExit(
            "Public bootstrap requires HTTPS origins and an explicit remote signing reference"
        )
for origin in [UI, *([PUBLIC_API] if PUBLIC_API else [])]:
    parsed = urlsplit(origin)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise SystemExit("Bootstrap requires canonical origins")
CALLBACK = UI + "/auth/callback"
TOKEN = None


class ApiFailure(Exception):
    def __init__(self, status):
        self.status = status


def request(method, path, body=None):
    headers = {"Content-Type": "application/json"}
    if TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            data = response.read(1024 * 1024)
            return json.loads(data) if data else None
    except urllib.error.HTTPError as error:
        raise ApiFailure(error.code) from None


def exists(name):
    return STORE.exists(name) if KUBERNETES else (ROOT / name).exists()


def load(name):
    return STORE.load(name) if KUBERNETES else (ROOT / name).read_text()


def remove(name):
    if KUBERNETES:
        STORE.remove(name)
    else:
        (ROOT / name).unlink()


def save(name, value):
    if KUBERNETES:
        STORE.save(name, value)
        return
    temporary = ROOT / (name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(value, output)
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(ROOT / name)


def items(path):
    result = []
    cursor = None
    for _ in range(100):
        page = request("GET", path + ("?cursor=" + cursor if cursor else ""))
        result.extend(page["items"])
        cursor = page.get("next_cursor")
        if not cursor:
            return result
    raise RuntimeError("Bootstrap inventory exceeded bound")


with (ROOT / ".configure.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        password = (
            Path("/bootstrap-inputs/operator-password").read_text()
            if KUBERNETES
            else load("operator-password")
        )
        try:
            TOKEN = request(
                "POST",
                "/v1/admin/auth/login",
                {"identifier": IDENTIFIER, "password": password},
            )["access_token"]
        except ApiFailure as error:
            if error.status != 401:
                raise
            initial = (
                Path("/bootstrap-inputs/bootstrap-password").read_text()
                if KUBERNETES
                else load("bootstrap-password")
            )
            TOKEN = request(
                "POST",
                "/v1/admin/auth/login",
                {"identifier": IDENTIFIER, "password": initial},
            )["access_token"]
            request(
                "POST",
                "/v1/admin/me/password",
                {"current_password": initial, "new_password": password},
            )
            TOKEN = request(
                "POST",
                "/v1/admin/auth/login",
                {"identifier": IDENTIFIER, "password": password},
            )["access_token"]
        directories = [
            d
            for d in items("/v1/admin/identity-directories")
            if d["name"] == "Auth360 platform"
        ]
        if len(directories) > 1:
            raise RuntimeError(
                "Ambiguous platform directory; operator recovery required"
            )
        directory = (
            directories[0]
            if directories
            else request(
                "POST", "/v1/admin/identity-directories", {"name": "Auth360 platform"}
            )
        )
        path = "/v1/admin/identity-directories/" + directory["id"]
        if directory["signup_policy"] != "open":
            request(
                "PUT",
                path + "/settings",
                {
                    "expected_revision": directory["revision"],
                    "signup_policy": "open",
                    "allow_organization_creation": False,
                    "allow_agent_delegation": False,
                },
            )
        directory = request("GET", path)
        if (
            PUBLIC_API
            and directory["issuer"] != PUBLIC_API + "/directories/" + directory["id"]
        ):
            raise RuntimeError("Public issuer configuration mismatch")
        if directory["status"] != "active":
            raise RuntimeError(
                "Platform directory is not active; operator recovery required"
            )
        keys = items(path + "/signing-keys")
        if not any(k["status"] == "active" for k in keys):
            staged = [k for k in keys if k["status"] == "staged"]
            if len(staged) > 1:
                raise RuntimeError("Ambiguous signing initialization")
            key = (
                staged[0]
                if staged
                else request(
                    "POST",
                    path + "/signing-keys",
                    {"key_reference": SIGNING_REFERENCE} if SIGNING_REFERENCE else {},
                )
            )
            request(
                "POST",
                path + "/signing-keys/" + key["id"] + "/activate",
                {"expected_revision": key["revision"]},
            )
        clients = [
            c
            for c in items(path + "/clients")
            if c["name"] == "Auth360 platform console"
        ]
        if len(clients) > 1:
            raise RuntimeError("Ambiguous platform client")
        client = (
            clients[0]
            if clients
            else request(
                "POST",
                path + "/clients",
                {
                    "name": "Auth360 platform console",
                    "enabled": True,
                    "token_endpoint_auth_method": "client_secret_basic",
                    "admission": "verified_directory_members",
                    "authorization_code": True,
                    "refresh_token": True,
                    "client_credentials": False,
                    "require_pkce": True,
                    "require_dpop": False,
                    "require_organization": False,
                    "redirect_uris": [CALLBACK],
                    "post_logout_redirect_uris": [UI + "/"],
                    "oidc_scopes": ["openid", "profile", "email"],
                    "scope_ids": [],
                },
            )
        )
        if (
            client["admission"] != "verified_directory_members"
            or client["redirect_uris"] != [CALLBACK]
            or client["post_logout_redirect_uris"] != [UI + "/"]
        ):
            raise RuntimeError(
                "Platform client configuration drift requires operator review"
            )
        if not exists("platform-oidc.json"):
            if exists("client-secret-pending"):
                raise RuntimeError(
                    "Ambiguous client secret issuance: operator recovery required"
                )
            save("client-secret-pending", {"client_id": client["id"]})
            issued = request(
                "POST",
                path + "/clients/" + client["id"] + "/secret",
                {"expected_revision": client["revision"]},
            )
            save(
                "platform-oidc.json",
                {
                    "issuer": directory["issuer"],
                    "client_id": client["id"],
                    "client_secret": issued["client_secret"],
                    "redirect_uri": CALLBACK,
                },
            )
            remove("client-secret-pending")
        else:
            config = json.loads(load("platform-oidc.json"))
            if (
                config["client_id"] != client["id"]
                or config["issuer"] != directory["issuer"]
                or config["redirect_uri"] != CALLBACK
            ):
                raise RuntimeError("Persisted platform issuer mismatch")
        if KUBERNETES:
            STORE.publish(load("platform-oidc.json"))
        else:
            # Publish only relying-party configuration into the platform's own volume.
            destination = Path(
                os.environ.get(
                    "AUTH360_BOOTSTRAP_OUTPUT_FILE", "/platform-config/oidc.json"
                )
            )
            value = load("platform-oidc.json").encode()
            if not destination.exists() or destination.read_bytes() != value:
                temporary = destination.with_suffix(".tmp")
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
                with os.fdopen(fd, "wb") as output:
                    output.write(value)
                    output.flush()
                    os.fsync(output.fileno())
                if os.geteuid() == 0:
                    os.chown(temporary, 65532, 65532)
                temporary.replace(destination)
        print("Platform authentication configured")
    except ApiFailure as error:
        raise SystemExit(
            f"Authentication bootstrap API failed with status {error.status}"
        ) from None
    except (OSError, ValueError):
        raise SystemExit(
            "Authentication bootstrap storage or transport failure"
        ) from None
