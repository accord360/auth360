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


def restore_fixture(compose, project):
    """Round-trip only a generated fixture into a network-isolated PostgreSQL container."""
    assert project.startswith("customer-fixture-")
    source = compose("ps", "-q", "customer-postgres")
    name = "customer-restore-fixture-" + uuid.uuid4().hex[:12]

    def run(*args, data=None):
        result = subprocess.run(
            args, input=data, capture_output=True, check=False, timeout=90
        )
        if result.returncode:
            raise RuntimeError(
                "Isolated fixture restore failed; diagnostic output withheld"
            )
        return result.stdout

    def dump(container):
        return run(
            "docker",
            "exec",
            container,
            "pg_dump",
            "-U",
            "customer",
            "-d",
            "customer_identity",
            "--no-owner",
            "--no-privileges",
            "--inserts",
        )

    def snapshot(container):
        def sql(query):
            return run(
                "docker",
                "exec",
                container,
                "psql",
                "-U",
                "customer",
                "-d",
                "customer_identity",
                "-Atc",
                query,
            )

        tables = (
            sql(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename"
            )
            .decode()
            .splitlines()
        )
        definitions = [
            sql(
                "SELECT table_name,column_name,data_type,is_nullable,coalesce(column_default,'') FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name,ordinal_position"
            ),
            sql(
                "SELECT conrelid::regclass::text,conname,pg_get_constraintdef(oid,true) FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY conrelid::regclass::text,conname"
            ),
            sql(
                "SELECT proname,pg_get_functiondef(oid) FROM pg_proc WHERE pronamespace='public'::regnamespace AND prokind='f' ORDER BY proname,pg_get_function_identity_arguments(oid)"
            ),
            sql(
                "SELECT tgrelid::regclass::text,tgname,pg_get_triggerdef(oid,true) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN (SELECT oid FROM pg_class WHERE relnamespace='public'::regnamespace) ORDER BY tgrelid::regclass::text,tgname"
            ),
            sql(
                "SELECT tablename,indexname,indexdef FROM pg_indexes WHERE schemaname='public' ORDER BY tablename,indexname"
            ),
        ]
        fingerprints = {}
        for table in tables:
            if not table.replace("_", "").isalnum():
                raise RuntimeError("Unexpected fixture table identifier")
            fingerprints[table] = sql(
                "SELECT md5(coalesce(string_agg(fingerprint,'' ORDER BY fingerprint),'')) FROM "
                '(SELECT md5(to_jsonb(t)::text) fingerprint FROM "'
                + table
                + '" t) hashes'
            )
        return definitions, fingerprints

    before = dump(source)
    source_state = snapshot(source)
    try:
        run(
            "docker",
            "run",
            "-d",
            "--name",
            name,
            "--network",
            "none",
            "--tmpfs",
            "/var/lib/postgresql/data",
            "-e",
            "POSTGRES_USER=customer",
            "-e",
            "POSTGRES_DB=customer_identity",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            "postgres:17-alpine",
        )
        for _ in range(60):
            ready = subprocess.run(
                [
                    "docker",
                    "exec",
                    name,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "customer",
                    "-d",
                    "customer_identity",
                ],
                capture_output=True,
                check=False,
                timeout=5,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("Isolated restore database did not become ready")
        run(
            "docker",
            "exec",
            "-i",
            name,
            "psql",
            "-U",
            "customer",
            "-d",
            "customer_identity",
            "-v",
            "ON_ERROR_STOP=1",
            data=before,
        )
        assert snapshot(name) == source_state, "Restored schema/data differs"
        assert snapshot(source) == source_state, "Source fixture changed"
        print(
            "Network-isolated backup/restore preserved fixture schema, data and source"
        )
    finally:
        subprocess.run(
            ["docker", "rm", "-f", name], capture_output=True, check=False, timeout=30
        )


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
                assert sql("SELECT schema_version FROM customer_installation") == "34"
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
                restore_fixture(compose, project)
                print(
                    "Customer container foundation upgrade passed"
                    if upgrade
                    else "Customer container fresh install passed"
                )
            finally:
                compose("down", "--volumes", "--remove-orphans")


if __name__ == "__main__":
    main()
