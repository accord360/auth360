"""Exercise shared PostgreSQL startup and both real migrators in disposable resources."""

import os
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
name = "auth360-schema-test-" + uuid.uuid4().hex[:12]


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


with tempfile.TemporaryDirectory(prefix=name, dir=ROOT) as temporary:
    material = Path(temporary)
    for directory in ["platform", "identity"]:
        path = material / directory
        path.mkdir()
        (path / "database-password").write_text("isolated-fixture-password")
    try:
        run(
            "docker",
            "run",
            "-d",
            "--name",
            name,
            "-e",
            "POSTGRES_DB=auth360",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "POSTGRES_PASSWORD_FILE=/postgres-secrets/admin-password",
            "-p",
            "127.0.0.1::5432",
            "-v",
            f"{material / 'platform'}:/platform-config:ro",
            "-v",
            f"{material / 'identity'}:/secrets:ro",
            "-v",
            f"{ROOT / 'infra/platform/postgres/entrypoint.sh'}:/entrypoint.sh:ro",
            "-v",
            f"{ROOT / 'infra/platform/postgres/initialize.sh'}:/docker-entrypoint-initdb.d/10-auth360.sh:ro",
            "--entrypoint",
            "/bin/sh",
            "postgres:17-alpine",
            "/entrypoint.sh",
            "postgres",
            stdout=subprocess.DEVNULL,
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
                    "postgres",
                    "-d",
                    "auth360",
                ],
                check=False,
                capture_output=True,
            )
            if ready.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("isolated PostgreSQL did not become ready")
        port = (
            subprocess.check_output(["docker", "port", name, "5432"], text=True)
            .strip()
            .rsplit(":", 1)[1]
        )
        env = os.environ.copy()
        for role, variable, package in [
            ("platform", "PLATFORM_SCHEMA_TEST_URL", "auth360-platform-adapters"),
            ("platform_auth", "CUSTOMER_SCHEMA_TEST_URL", "customer-identity-adapters"),
        ]:
            env[variable] = (
                f"postgres://{role}:isolated-fixture-password@127.0.0.1:{port}/auth360"
            )
            run(
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                "schema_namespace",
                "--",
                "--ignored",
                env=env,
                cwd=ROOT,
            )
        password = subprocess.check_output(
            ["docker", "exec", name, "cat", "/postgres-secrets/admin-password"],
            text=True,
        ).strip()
        env["CUSTOMER_TEST_DATABASE_URL"] = (
            f"postgres://postgres:{quote(password, safe='')}@127.0.0.1:{port}/postgres"
        )
        run(
            "cargo",
            "test",
            "--locked",
            "-p",
            "customer-identity-adapters",
            "--test",
            "postgres",
            "migration_restart_concurrency_and_history",
            "--",
            "--ignored",
            env=env,
            cwd=ROOT,
        )
        run("docker", "restart", name, stdout=subprocess.DEVNULL)
        for _ in range(30):
            result = subprocess.run(
                [
                    "docker",
                    "exec",
                    name,
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "auth360",
                    "-Atc",
                    "SELECT count(*) FROM pg_tables WHERE tablename='_sqlx_migrations' AND schemaname IN ('platform','platform_auth')",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                assert result.stdout.strip() == "2", result.stdout
                break
            time.sleep(1)
        else:
            raise RuntimeError("restart failed")
        print(
            "Shared database: both migrations, schema isolation, and retained restart passed"
        )
    finally:
        subprocess.run(
            ["docker", "rm", "-fv", name], check=False, stdout=subprocess.DEVNULL
        )
