"""Verify Scalar in Chromium against a disposable real customer API/database."""

import base64
import importlib.util
import os
import signal
import subprocess
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    """Own fixture lifecycle and run the documentation browser acceptance test."""
    spec = importlib.util.spec_from_file_location(
        "foundation", ROOT / "scripts/customer-foundation-smoke.py"
    )
    foundation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(foundation)
    database = "customer_docs_fixture_" + uuid.uuid4().hex
    container = os.environ.get("CUSTOMER_TEST_POSTGRES_CONTAINER", "auth360-postgres-1")
    database_port = int(os.environ.get("CUSTOMER_TEST_POSTGRES_PORT", "5432"))
    port = foundation.free_port()
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("CUSTOMER_", "OTEL_"))
    }
    env.update(
        CUSTOMER_ADMIN_SESSION_KEY=base64.urlsafe_b64encode(bytes([1]) * 32)
        .decode()
        .rstrip("="),
        CUSTOMER_USER_SESSION_KEY=base64.urlsafe_b64encode(bytes([2]) * 32)
        .decode()
        .rstrip("="),
        CUSTOMER_ENVIRONMENT="local",
        CUSTOMER_PUBLIC_ORIGIN="http://127.0.0.1:3003",
        CUSTOMER_DATABASE_URL=f"postgres://postgres:postgres@127.0.0.1:{database_port}/{database}",
        CUSTOMER_BIND_ADDRESS=f"127.0.0.1:{port}",
        CUSTOMER_DOCS_TEST_URL=f"http://127.0.0.1:{port}",
    )
    foundation.sql(container, "postgres", f"CREATE DATABASE {database}")
    process = None
    try:
        with tempfile.TemporaryFile() as logs:
            process = subprocess.Popen(
                [ROOT / "target/debug/customer-identity-api"],
                env=env,
                stdout=logs,
                stderr=logs,
            )
            foundation.wait_ready(process, port)
            subprocess.run(
                [
                    "vp",
                    "exec",
                    "playwright",
                    "test",
                    "--config",
                    "apps/customer-identity-api/playwright.config.ts",
                ],
                cwd=ROOT,
                env=env,
                check=True,
                timeout=90,
            )
    finally:
        if process is not None and process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        foundation.sql(container, "postgres", f"DROP DATABASE {database} WITH (FORCE)")


if __name__ == "__main__":
    main()
