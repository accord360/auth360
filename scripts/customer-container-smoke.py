"""Run the built customer image with isolated Compose volumes, fresh and foundation schemas."""

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHC = "$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q"


def main():
    """Own and remove only randomly named fixture projects/volumes."""
    spec = importlib.util.spec_from_file_location(
        "foundation", ROOT / "scripts/customer-foundation-smoke.py"
    )
    foundation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(foundation)
    for upgrade in [False, True]:
        project = "customer-fixture-" + uuid.uuid4().hex[:12]
        port = foundation.free_port()
        with tempfile.TemporaryDirectory() as temporary:
            env_file = Path(temporary) / "customer.env"
            override = Path(temporary) / "compose.json"
            env_file.write_text(
                "\n".join(
                    f"{key}='{value}'"
                    for key, value in {
                        "CUSTOMER_ENVIRONMENT": "local",
                        "CUSTOMER_PUBLIC_ORIGIN": f"http://127.0.0.1:{port}",
                        "CUSTOMER_ADMIN_SESSION_KEY": base64.urlsafe_b64encode(
                            bytes([1]) * 32
                        )
                        .decode()
                        .rstrip("="),
                        "CUSTOMER_USER_SESSION_KEY": base64.urlsafe_b64encode(
                            bytes([2]) * 32
                        )
                        .decode()
                        .rstrip("="),
                        "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER": "owner@example.test",
                        "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER": PHC,
                        # Deliberately unreachable collector must not affect authentication.
                        "CUSTOMER_TELEMETRY_ENABLED": "true",
                        "CUSTOMER_TRACE_SAMPLE_RATIO": "1",
                        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:9/v1/traces",
                    }.items()
                )
                + "\n"
            )
            override.write_text(
                json.dumps(
                    {
                        "services": {
                            "customer-api": {
                                "image": "auth360-customer-completion:local"
                            }
                        }
                    }
                )
            )
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith(("CUSTOMER_", "OTEL_"))
            }
            env.update(
                CUSTOMER_ENV_FILE=str(env_file),
                CUSTOMER_POSTGRES_PASSWORD="fixture-only-password",
                CUSTOMER_HOST_PORT=str(port),
            )
            command = [
                "docker",
                "compose",
                "-p",
                project,
                "-f",
                str(ROOT / "infra/customer/compose.yml"),
                "-f",
                str(override),
                "--profile",
                "customer",
            ]

            def compose(*args, command=command, env=env):
                return subprocess.run(
                    [*command, *args],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=90,
                ).stdout.strip()

            def sql(statement):
                return compose(
                    "exec",
                    "-T",
                    "customer-postgres",
                    "psql",
                    "-U",
                    "customer",
                    "-d",
                    "customer_identity",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-Atc",
                    statement,
                )

            def request(path, data=None, token=None, port=port):
                headers = {"Content-Type": "application/json"}
                if token:
                    headers["Authorization"] = "Bearer " + token
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}" + path,
                    json.dumps(data).encode() if data is not None else None,
                    headers,
                )
                with urllib.request.urlopen(request, timeout=10) as response:
                    return json.load(response)

            try:
                compose("config", "--quiet")
                compose("up", "-d", "--wait", "customer-postgres")
                checksum = None
                if upgrade:
                    source = (
                        ROOT
                        / "packages/customer-identity/customer-identity-adapters/migrations/20261024000000_customer_installation.sql"
                    ).read_bytes()
                    checksum = hashlib.sha384(source).hexdigest()
                    sql(
                        "CREATE TABLE _sqlx_migrations(version BIGINT PRIMARY KEY,description TEXT NOT NULL,installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),success BOOLEAN NOT NULL,checksum BYTEA NOT NULL,execution_time BIGINT NOT NULL);"
                        + source.decode()
                        + f"INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) VALUES(20261024000000,'customer installation',true,decode('{checksum}','hex'),0)"
                    )
                compose("up", "-d", "--no-build", "--wait", "customer-api")
                assert request("/health/ready")["status"] == "ready"
                login = request(
                    "/v1/admin/auth/login",
                    {"identifier": "owner@example.test", "password": " correct café "},
                )
                request(
                    "/v1/admin/me/password",
                    {
                        "current_password": " correct café ",
                        "new_password": "container fixture password",
                    },
                    login["access_token"],
                )
                admin = request(
                    "/v1/admin/auth/login",
                    {
                        "identifier": "owner@example.test",
                        "password": "container fixture password",
                    },
                )["access_token"]
                directory = request(
                    "/v1/admin/identity-directories",
                    {"name": "Independent container"},
                    admin,
                )
                assert directory["issuer"].startswith(
                    f"http://127.0.0.1:{port}/directories/"
                )
                assert sql("SELECT schema_version FROM customer_installation") == "24"
                if checksum:
                    assert (
                        sql(
                            "SELECT encode(checksum,'hex') FROM _sqlx_migrations ORDER BY version LIMIT 1"
                        )
                        == checksum
                    )
                # Exercise the actual offline executable, not an HTTP recovery bypass.
                compose(
                    "run",
                    "--rm",
                    "--no-deps",
                    "-e",
                    "CUSTOMER_OPERATOR_RECOVERY_CONFIRM=restore-deployment-owner",
                    "-e",
                    "CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER=owner@example.test",
                    "-e",
                    "CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER=" + PHC,
                    "--entrypoint",
                    "customer-recover-owner",
                    "customer-api",
                )
                restored = request(
                    "/v1/admin/auth/login",
                    {"identifier": "owner@example.test", "password": " correct café "},
                )
                request(
                    "/v1/admin/me/password",
                    {
                        "current_password": " correct café ",
                        "new_password": "restored container password",
                    },
                    restored["access_token"],
                )
                assert (
                    sql(
                        "SELECT count(*) FROM customer_administration_audit WHERE actor_kind='operator'"
                    )
                    == "1"
                )
                logs = compose("logs", "--no-color", "customer-api")
                assert "container fixture password" not in logs and PHC not in logs
                running = compose(
                    "ps", "--services", "--status", "running"
                ).splitlines()
                assert sorted(running) == ["customer-api", "customer-postgres"]
                started = time.monotonic()
                compose("stop", "customer-api")
                assert time.monotonic() - started < 20
                print(
                    "Customer container foundation upgrade passed"
                    if upgrade
                    else "Customer container fresh install passed"
                )
            finally:
                compose("down", "--volumes", "--remove-orphans")


if __name__ == "__main__":
    main()
