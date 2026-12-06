"""Fixed root-project Customer Identity template. No caller-selected paths or commands."""

import fcntl
import json
import os
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(os.environ.get("AUTH360_COMPOSE_ROOT", "/workspace"))
TARGET = ROOT / "docker-compose.override.yml"
OWNER = "auth360-platform-managed-v1"


def canonical(value):
    parsed = uuid.UUID(value)
    if str(parsed) != value:
        raise ValueError("Noncanonical resource identifier")
    return value


def render(installation, records, images):
    canonical(installation)
    if set(images) != {"api", "ui", "mail", "database"} or any(
        not re.fullmatch(r"sha256:[0-9a-f]{64}", v) for v in images.values()
    ):
        raise ValueError("Pinned image manifest required")
    services, networks, volumes = {}, {}, {}
    for record in records:
        if (
            set(record) - {"vault"}
            != {"id", "workspace", "api_port", "ui_port", "retired"}
            or type(record.get("vault", False)) is not bool
        ):
            raise ValueError("Unsupported deployment configuration")
        deployment, workspace = canonical(record["id"]), canonical(record["workspace"])
        api_port, ui_port = record["api_port"], record["ui_port"]
        if (
            type(api_port) is not int
            or type(ui_port) is not int
            or not 32000 <= api_port <= 32999
            or ui_port != api_port + 1000
            or type(record["retired"]) is not bool
        ):
            raise ValueError("Invalid endpoint reservation")
        prefix = "customer-" + deployment
        labels = {
            "auth360.installation": installation,
            "auth360.workspace": workspace,
            "auth360.deployment": deployment,
        }
        volumes[prefix + "-data"] = {"labels": labels}
        networks[prefix] = {"internal": True, "labels": labels}
        networks[prefix + "-edge"] = {"labels": labels}
        if record["retired"]:
            # Compose prunes unreferenced resources even when declared. A zero-
            # replica inventory service keeps retained resources in plain down -v
            # without running a retired product or attaching its writable data.
            services[prefix + "-retained"] = {
                "profiles": ["managed"],
                "image": images["database"],
                "entrypoint": ["/bin/true"],
                "command": [],
                "deploy": {"replicas": 0},
                "user": "65532:65532",
                "read_only": True,
                "labels": labels,
                "networks": [prefix, prefix + "-edge"],
                "volumes": [prefix + "-data:/retained:ro"],
            }
            continue
        material = {
            "type": "volume",
            "source": "managed-material",
            "target": "/run/customer",
            "read_only": True,
            "volume": {"subpath": deployment},
        }
        common = {
            "profiles": ["managed"],
            "labels": labels,
            "networks": [prefix],
            "cpus": 0.5,
            "mem_limit": "512m",
            "stop_grace_period": "15s",
        }
        db = prefix + "-db"
        api = prefix + "-api"
        services[db] = {
            **common,
            "image": images["database"],
            "environment": {
                "POSTGRES_DB": "customer",
                "POSTGRES_USER": "customer",
                "POSTGRES_PASSWORD_FILE": "/run/customer/database-password",
            },
            "volumes": [material, prefix + "-data:/var/lib/postgresql/data"],
            "healthcheck": {
                "test": ["CMD-SHELL", "pg_isready -U customer -d customer"],
                "interval": "2s",
                "timeout": "3s",
                "retries": 30,
            },
        }
        services[api] = {
            **common,
            "networks": [prefix, prefix + "-edge"],
            "image": images["api"],
            "entrypoint": ["/bin/sh", "-ec"],
            "command": [
                'export CUSTOMER_DATABASE_URL="postgres://customer:$$(cat /run/customer/database-password)@'
                + db
                + ':5432/customer"; exec customer-identity-api'
            ],
            "environment": {
                "CUSTOMER_BIND_ADDRESS": "0.0.0.0:3002",
                "CUSTOMER_ENVIRONMENT": "local",
                "CUSTOMER_PUBLIC_ORIGIN": f"http://localhost:{api_port}",
                "CUSTOMER_ADMIN_SESSION_KEY_FILE": "/run/customer/admin-session-key",
                "CUSTOMER_USER_SESSION_KEY_FILE": "/run/customer/user-session-key",
                "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER_FILE": "/run/customer/administrator-identifier",
                "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER_FILE": "/run/customer/bootstrap-verifier",
                "CUSTOMER_SIGNING_BACKEND": "local_dev",
                "CUSTOMER_SIGNING_ENCRYPTION_KEY_FILE": "/run/customer/signing-key",
                "CUSTOMER_MAIL_TRANSPORT": "smtp",
                "CUSTOMER_CHALLENGE_KEY_FILE": "/run/customer/challenge-key",
                "CUSTOMER_DELIVERY_ENCRYPTION_KEY_FILE": "/run/customer/delivery-key",
                "CUSTOMER_SMTP_HOST": "127.0.0.1",
                "CUSTOMER_SMTP_PORT": "1025",
                "CUSTOMER_SMTP_SECURITY": "local_fixture",
                "CUSTOMER_SMTP_FROM": "identity@auth360.local",
                "CUSTOMER_AUTH_UI_ORIGIN": "http://localhost:3000",
                "CUSTOMER_PASSKEY_RP_ID": "localhost",
                "CUSTOMER_PASSKEY_ALLOWED_ORIGINS": "http://localhost:3000",
                "CUSTOMER_AUTH_UI_BASE_PATH": f"/customer-identity/{deployment}",
            },
            "ports": [f"127.0.0.1:{api_port}:3002", f"127.0.0.1:{ui_port + 1000}:8025"],
            "volumes": [material],
            "depends_on": {db: {"condition": "service_healthy"}},
            "healthcheck": {
                "test": [
                    "CMD",
                    "curl",
                    "--fail",
                    "--silent",
                    "http://localhost:3002/health/ready",
                ],
                "interval": "3s",
                "timeout": "3s",
                "retries": 30,
            },
        }
        if os.environ.get("AUTH360_PLATFORM_MAIL_TRANSPORT") == "relay360":
            endpoint = os.environ.get("AUTH360_PLATFORM_RELAY360_ENDPOINT", "")
            sender = os.environ.get("AUTH360_PLATFORM_RELAY360_SENDER_ID", "")
            from urllib.parse import urlsplit

            url = urlsplit(endpoint)
            if (
                url.scheme not in {"https", "http"}
                or not url.hostname
                or url.username
                or url.password
                or url.query
                or url.fragment
                or url.path not in {"", "/"}
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", sender)
                or (
                    url.scheme == "http"
                    and os.environ.get("AUTH360_PLATFORM_RELAY360_LOCAL") != "true"
                )
            ):
                raise ValueError("Invalid managed Relay360 settings")
            services[api]["extra_hosts"] = ["host.docker.internal:host-gateway"]
            environment = services[api]["environment"]
            for key in list(environment):
                if key.startswith("CUSTOMER_SMTP_"):
                    del environment[key]
            environment.update(
                CUSTOMER_MAIL_TRANSPORT="relay360",
                CUSTOMER_RELAY360_ENDPOINT=endpoint,
                CUSTOMER_RELAY360_SENDER_ID=sender,
                CUSTOMER_RELAY360_SERVICE_KEY_FILE="/run/customer/relay360-service-key",
            )
        if record.get("vault", False):
            services[api]["environment"].update(
                {
                    "CUSTOMER_VAULT_BACKEND": "local_dev",
                    "CUSTOMER_VAULT_ENCRYPTION_KEY_FILE": "/run/customer/vault-key",
                }
            )
        services[prefix + "-mail"] = {
            "profiles": ["managed"],
            "labels": labels,
            "image": images["mail"],
            "network_mode": "service:" + api,
            "depends_on": {api: {"condition": "service_started"}},
            "cpus": 0.25,
            "mem_limit": "128m",
        }
        services[prefix + "-ui"] = {
            **common,
            "networks": [prefix + "-edge", "platform-product-edge"],
            "image": images["ui"],
            "environment": {
                "API_URL": f"http://{api}:3002",
                "CUSTOMER_UI_ENVIRONMENT": "local",
                "CUSTOMER_UI_PUBLIC_ORIGIN": "http://localhost:3000",
                "CUSTOMER_UI_BASE_PATH": f"/customer-identity/{deployment}",
                "CUSTOMER_UI_LOCAL_MAILBOX_URL": f"http://localhost:{ui_port + 1000}",
                "CUSTOMER_UI_SESSION_KEYS_FILE": "/run/customer/ui-session-key",
                "HOST": "0.0.0.0",
                "PORT": "3012",
            },
            "ports": [f"127.0.0.1:{ui_port}:3012"],
            "volumes": [material],
            "depends_on": {api: {"condition": "service_healthy"}},
        }
    return {
        "x-auth360-managed": {
            "owner": OWNER,
            "installation": installation,
            "records": sorted(records, key=lambda r: r["id"]),
            "images": images,
        },
        "services": services,
        "networks": networks,
        "volumes": volumes,
    }


def update(record, installation, images):
    ROOT.mkdir(parents=True, exist_ok=True)
    with (ROOT / ".auth360-compose.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        records = []
        if TARGET.exists():
            old = json.loads(TARGET.read_text())
            metadata = old.get("x-auth360-managed", {})
            if (
                metadata.get("owner") != OWNER
                or metadata.get("installation") != installation
                or metadata.get("images") != images
            ):
                raise ValueError("Root override ownership or pinned image mismatch")
            records = metadata["records"]
        records = [r for r in records if r["id"] != record["id"]] + [record]
        document = render(installation, records, images)
        temporary = TARGET.with_suffix(".tmp")
        with temporary.open("w") as output:
            json.dump(document, output, sort_keys=True, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(TARGET)
        route_root = Path(os.environ.get("AUTH360_GATEWAY_ROUTES", "/platform-routes"))
        route_root.mkdir(parents=True, exist_ok=True)
        route_tmp = route_root / "routes.tmp"
        route_tmp.write_text(
            json.dumps({"deployments": [r["id"] for r in records if not r["retired"]]})
        )
        route_tmp.chmod(0o644)
        route_tmp.replace(route_root / "routes.json")
        directory = os.open(ROOT, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


if __name__ == "__main__":
    try:
        data = json.load(sys.stdin)
        update(data["record"], data["installation"], data["images"])
    except (KeyError, ValueError, OSError):
        raise SystemExit("Managed Compose manifest rejected") from None
