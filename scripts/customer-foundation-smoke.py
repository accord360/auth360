"""Check the customer process using only generated PostgreSQL fixture databases."""

import argparse
import base64
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sql(container, database, statement):
    """Execute fixture SQL through the explicitly selected local PostgreSQL container."""
    return subprocess.run(
        [
            "docker",
            "exec",
            container,
            "psql",
            "-U",
            "postgres",
            "-d",
            database,
            "-v",
            "ON_ERROR_STOP=1",
            "-Atc",
            statement,
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def free_port():
    """Reserve an ephemeral candidate port; startup still detects binding races."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(port, path, headers=None):
    """Return status/body from the loopback fixture without external proxy routing."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(
            urllib.request.Request(
                f"http://127.0.0.1:{port}{path}", headers=headers or {}
            ),
            timeout=3,
        )
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.read()


def wait_ready(process, port):
    """Poll a bounded startup deadline and detect premature process exit."""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        assert process.poll() is None, "customer process exited before readiness"
        try:
            if request(port, "/health/ready")[0] == 200:
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.05)
    raise AssertionError("customer startup deadline exceeded")


def main():
    """Exercise startup failures, readiness recovery, signals and optional Jaeger export."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-container", default="auth360-postgres-1")
    parser.add_argument("--postgres-port", type=int, default=5432)
    parser.add_argument("--jaeger", action="store_true")
    args = parser.parse_args()
    database = "customer_process_fixture_" + uuid.uuid4().hex
    binary = ROOT / "target/debug/customer-identity-api"
    assert binary.exists(), "build customer-identity-api-server first"
    # Do not inherit exporter configuration or credentials from a developer's shell.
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
        CUSTOMER_DATABASE_URL=f"postgres://postgres:postgres@127.0.0.1:{args.postgres_port}/{database}",
        CUSTOMER_DB_TIMEOUT_SECONDS="1",
    )
    sql(args.postgres_container, "postgres", f"CREATE DATABASE {database}")
    processes = []
    try:
        invalid = dict(env, CUSTOMER_BIND_ADDRESS="secret-canary")
        result = subprocess.run(
            [binary], check=False, env=invalid, capture_output=True, timeout=5
        )
        assert result.returncode != 0 and b"secret-canary" not in result.stderr
        missing = {k: v for k, v in env.items() if k != "CUSTOMER_DATABASE_URL"}
        assert (
            subprocess.run(
                [binary], check=False, env=missing, capture_output=True, timeout=5
            ).returncode
            != 0
        )
        unavailable = dict(
            env,
            CUSTOMER_DATABASE_URL=f"postgres://secret-canary@127.0.0.1:{free_port()}/absent",
        )
        result = subprocess.run(
            [binary], check=False, env=unavailable, capture_output=True, timeout=5
        )
        assert result.returncode != 0 and b"secret-canary" not in result.stderr
        trace_id = uuid.uuid4().hex
        for index, stop_signal in enumerate((signal.SIGTERM, signal.SIGINT)):
            port = free_port()
            current = dict(env, CUSTOMER_BIND_ADDRESS=f"127.0.0.1:{port}")
            if index == 1:
                # A valid unavailable collector must not prevent readiness or shutdown.
                current.update(
                    CUSTOMER_TELEMETRY_ENABLED="true",
                    CUSTOMER_TRACE_SAMPLE_RATIO="1",
                    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=f"http://127.0.0.1:{free_port()}/v1/traces",
                )
            elif args.jaeger:
                current.update(
                    CUSTOMER_TELEMETRY_ENABLED="true",
                    CUSTOMER_TRACE_SAMPLE_RATIO="1",
                    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT="http://127.0.0.1:4318/v1/traces",
                )
            with tempfile.TemporaryFile() as logs:
                process = subprocess.Popen(
                    [binary], env=current, stdout=logs, stderr=logs
                )
                processes.append(process)
                wait_ready(process, port)
                assert request(port, "/health/live")[0] == 200
                assert (
                    request(
                        port,
                        "/health/ready?secret-canary",
                        {
                            "traceparent": f"00-{trace_id}-2222222222222222-01",
                            "authorization": "secret-canary",
                        },
                    )[0]
                    == 200
                )
                # Binding conflict must fail even with a valid database.
                result = subprocess.run(
                    [binary], check=False, env=current, capture_output=True, timeout=8
                )
                assert result.returncode != 0
                sql(
                    args.postgres_container,
                    database,
                    "ALTER TABLE customer_installation RENAME TO temporarily_unavailable",
                )
                assert request(port, "/health/ready")[0] == 503
                assert request(port, "/health/live")[0] == 200
                sql(
                    args.postgres_container,
                    database,
                    "ALTER TABLE temporarily_unavailable RENAME TO customer_installation",
                )
                assert request(port, "/health/ready")[0] == 200
                started = time.monotonic()
                process.send_signal(stop_signal)
                assert process.wait(timeout=14) == 0
                assert time.monotonic() - started < 13
                logs.seek(0)
                assert b"secret-canary" not in logs.read()
        # Corrupted history must fail startup before accepting HTTP.
        sql(
            args.postgres_container,
            database,
            "UPDATE _sqlx_migrations SET checksum=decode('00','hex')",
        )
        assert (
            subprocess.run(
                [binary], check=False, env=env, capture_output=True, timeout=8
            ).returncode
            != 0
        )
        if args.jaeger:
            deadline = time.monotonic() + 15
            while True:
                status, body = request(16686, f"/api/traces/{trace_id}")
                if status == 200 and json.loads(body).get("data"):
                    data = json.loads(body)["data"]
                    assert "customer-identity-api" in json.dumps(data)
                    assert "secret-canary" not in json.dumps(data)
                    break
                assert time.monotonic() < deadline, "trace did not reach Jaeger"
                time.sleep(0.2)
            print("Jaeger trace ingestion verified.")
        print(
            "Customer startup, readiness recovery, redaction and shutdown checks passed."
        )
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
        sql(
            args.postgres_container,
            "postgres",
            f"DROP DATABASE {database} WITH (FORCE)",
        )


if __name__ == "__main__":
    main()
