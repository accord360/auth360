# /// script
# dependencies = ["aiosmtpd", "cryptography"]
# ///
"""Run the production customer UI against disposable API, mail and database fixtures."""

import http.cookiejar
import importlib.util
import json
import os
import re
import secrets
import signal
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def runtime_checks(env, processes, logs, foundation, ui_port, api_port):
    """Exercise production startup, restart, dependency failure and secret boundaries."""
    origin = env["CUSTOMER_UI_PUBLIC_ORIGIN"]
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    html = browser.open(origin + "/admin/login").read().decode()
    csrf = re.search(r'name="_csrf" value="([^"]+)"', html)[1]
    payload = urllib.parse.urlencode(
        {
            "_csrf": csrf,
            "identifier": "owner@example.test",
            "password": "fixture owner password",
        }
    ).encode()
    browser.open(
        urllib.request.Request(
            origin + "/admin/login", data=payload, headers={"Origin": origin}
        )
    ).read()
    cookie_before = next(c.value for c in jar if c.name == "customer_ui_admin")
    ui_command = ["node", "scripts/start.mjs"]
    cwd = ROOT / "apps/customer-identity-ui"
    # A fresh process with the same keyring accepts the existing cookie.
    processes[1].terminate()
    processes[1].wait(timeout=15)
    outage_env = {
        **env,
        "CUSTOMER_UI_TELEMETRY_ENABLED": "true",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": f"http://127.0.0.1:{foundation.free_port()}/v1/traces",
    }
    process = subprocess.Popen(
        ui_command, cwd=cwd, env=outage_env, stdout=logs, stderr=logs
    )
    processes.append(process)
    foundation.wait_ready(process, ui_port)
    page = browser.open(origin + "/admin/account")
    assert page.url.endswith("/admin/account") and page.status == 200
    assert next(c.value for c in jar if c.name == "customer_ui_admin") == cookie_before
    # API loss makes readiness unavailable but keeps liveness available.
    processes[0].terminate()
    processes[0].wait(timeout=15)
    assert browser.open(origin + "/health/live").status == 200
    try:
        browser.open(origin + "/health/ready")
        raise AssertionError("Readiness accepted an unavailable API")
    except urllib.error.HTTPError as error:
        assert error.code == 503
    html = browser.open(origin + "/admin/account").read().decode()
    assert "Page unavailable" in html
    api_process = subprocess.Popen(
        [str(ROOT / "target/debug/customer-identity-api")],
        cwd=ROOT,
        env=env,
        stdout=logs,
        stderr=logs,
    )
    processes.append(api_process)
    foundation.wait_ready(api_process, api_port)
    assert browser.open(origin + "/health/ready").status == 200
    assert browser.open(origin + "/admin/account").url.endswith("/admin/account")
    # Production must fail before listening when a session key is missing.
    invalid = {
        **env,
        "CUSTOMER_UI_ENVIRONMENT": "production",
        "CUSTOMER_UI_PUBLIC_ORIGIN": "https://identity.example.test",
    }
    invalid.pop("CUSTOMER_UI_SESSION_KEYS", None)
    result = subprocess.run(
        ui_command, cwd=cwd, env=invalid, capture_output=True, timeout=15, check=False
    )
    assert result.returncode != 0
    logs.flush()
    logs.seek(0)
    text = logs.read().decode(errors="replace")
    for secret in [
        "fixture owner password",
        "replacement fixture password",
        "customer fixture password",
        env["CUSTOMER_UI_SESSION_KEYS"],
    ]:
        assert secret not in text, "Sensitive value found in process logs"
    for asset in (cwd / ".output/public").rglob("*.js"):
        contents = asset.read_text()
        assert env["CUSTOMER_UI_SESSION_KEYS"] not in contents
        assert env["API_URL"] not in contents
    if os.environ.get("CUSTOMER_UI_TEST_JAEGER_URL"):
        trace_ids = [
            json.loads(line)["trace_id"]
            for line in text.splitlines()
            if line.startswith('{"event":"http_request"')
        ]
        correlated = False
        for _ in range(10):
            for trace_id in trace_ids[-50:]:
                try:
                    data = json.load(
                        urllib.request.urlopen(
                            os.environ["CUSTOMER_UI_TEST_JAEGER_URL"]
                            + "/api/traces/"
                            + trace_id
                        )
                    )
                except urllib.error.HTTPError:
                    continue
                for trace in data.get("data", []):
                    services = {p["serviceName"] for p in trace["processes"].values()}
                    correlated |= {
                        "customer-identity-ui",
                        "customer-identity-api",
                    }.issubset(services)
                    rendered = json.dumps(trace)
                    for forbidden in [
                        "fixture owner password",
                        "solo@example.test",
                        "replacement fixture password",
                    ]:
                        assert forbidden not in rendered
            if correlated:
                break
            time.sleep(1)
        assert correlated, "No correlated UI/API trace reached Jaeger"
        print("Correlated UI/API Jaeger traces verified; sensitive values absent.")
    print(
        "Runtime restart/replica cookie, collector outage, API outage/recovery, missing production key, assets and log checks passed."
    )


def main():
    foundation = module("foundation", "scripts/customer-foundation-smoke.py")
    protocol = module("protocol_fixture", "scripts/customer-protocol-smoke.py")
    container = os.environ.get("CUSTOMER_TEST_POSTGRES_CONTAINER", "auth360-postgres-1")
    db_port = os.environ.get("CUSTOMER_TEST_POSTGRES_PORT", "5432")
    database = "customer_ui_fixture_" + uuid.uuid4().hex
    api_port, ui_port, smtp_port, control_port, provider_port, rp_port = [
        foundation.free_port() for _ in range(6)
    ]
    mounted = os.environ.get("CUSTOMER_UI_TEST_GATEWAY") == "1"
    gateway_port = foundation.free_port() if mounted else ui_port
    deployment = str(uuid.uuid4())
    mount = f"/customer-identity/{deployment}" if mounted else ""
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("CUSTOMER_", "OTEL_"))
    }
    env.update(
        CUSTOMER_ENVIRONMENT="local",
        CUSTOMER_PUBLIC_ORIGIN=f"http://127.0.0.1:{api_port}",
        CUSTOMER_AUTH_UI_ORIGIN=f"http://localhost:{gateway_port}",
        CUSTOMER_DATABASE_URL=f"postgres://postgres:{urllib.parse.quote(os.environ.get('CUSTOMER_TEST_POSTGRES_PASSWORD', 'postgres'), safe='')}@127.0.0.1:{db_port}/{database}",
        CUSTOMER_PASSKEY_RP_ID="localhost",
        CUSTOMER_PASSKEY_ALLOWED_ORIGINS=f"http://localhost:{gateway_port}",
        CUSTOMER_BIND_ADDRESS=f"127.0.0.1:{api_port}",
        CUSTOMER_MAIL_TRANSPORT="smtp",
        CUSTOMER_SMTP_HOST="127.0.0.1",
        CUSTOMER_SMTP_PORT=str(smtp_port),
        CUSTOMER_SMTP_SECURITY="local_fixture",
        CUSTOMER_SMTP_FROM="identity@example.test",
        CUSTOMER_SIGNING_BACKEND="local_dev",
        CUSTOMER_VAULT_BACKEND="local_dev",
        CUSTOMER_VAULT_ENCRYPTION_KEY=secrets.token_urlsafe(32),
        CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER="owner@example.test",
        CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER="$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q",
        CUSTOMER_UI_ENVIRONMENT="local",
        CUSTOMER_UI_PUBLIC_ORIGIN=f"http://localhost:{gateway_port}",
        API_URL=f"http://127.0.0.1:{api_port}",
        CUSTOMER_UI_SESSION_KEYS=secrets.token_urlsafe(32),
        HOST="127.0.0.1",
        PORT=str(ui_port),
        CUSTOMER_UI_TEST_ORIGIN=f"http://localhost:{gateway_port}",
        CUSTOMER_UI_TEST_API=f"http://127.0.0.1:{api_port}",
        CUSTOMER_UI_TEST_CONTROL=f"http://127.0.0.1:{control_port}",
    )
    if mounted:
        env.update(
            CUSTOMER_UI_BASE_PATH=mount,
            CUSTOMER_AUTH_UI_BASE_PATH=mount,
            CUSTOMER_UI_TEST_MOUNT=mount,
            CUSTOMER_UI_TEST_DEPLOYMENT=deployment,
        )
    trace_endpoint = os.environ.get("CUSTOMER_UI_TEST_TRACE_ENDPOINT")
    if trace_endpoint:
        env.update(
            CUSTOMER_TELEMETRY_ENABLED="true",
            CUSTOMER_UI_TELEMETRY_ENABLED="true",
            CUSTOMER_TRACE_SAMPLE_RATIO="1",
            OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=trace_endpoint,
        )
    for name in [
        "ADMIN_SESSION_KEY",
        "USER_SESSION_KEY",
        "CHALLENGE_KEY",
        "DELIVERY_ENCRYPTION_KEY",
        "SIGNING_ENCRYPTION_KEY",
    ]:
        env["CUSTOMER_" + name] = secrets.token_urlsafe(32)
    env["CUSTOMER_PROVIDER_FIXTURE_ORIGIN"] = f"http://127.0.0.1:{provider_port}"
    env["CUSTOMER_UI_TEST_PROVIDER"] = env["CUSTOMER_PROVIDER_FIXTURE_ORIGIN"]
    provider_module = module(
        "provider_fixture", "scripts/customer-ui-provider-fixture.py"
    )
    provider = ThreadingHTTPServer(
        ("127.0.0.1", provider_port),
        provider_module.handler(env["CUSTOMER_PROVIDER_FIXTURE_ORIGIN"]),
    )
    protocol.STATE.update(
        api=env["CUSTOMER_PUBLIC_ORIGIN"],
        ui=env["CUSTOMER_UI_PUBLIC_ORIGIN"],
        rp=f"http://127.0.0.1:{rp_port}",
        rp_port=rp_port,
    )
    env["CUSTOMER_UI_TEST_RP"] = protocol.STATE["rp"]
    rp = ThreadingHTTPServer(("127.0.0.1", rp_port), protocol.Handler)

    class Control(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.path == "/reset-attempts":
                # This control server exists only inside this disposable test fixture.
                assert database.startswith("customer_ui_fixture_")
                foundation.sql(
                    container, database, "DELETE FROM customer_authentication_attempts"
                )
                self.send_response(204)
                self.end_headers()
                return
            data = json.loads(
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
            )
            if self.path in {
                "/seed-agent-connection",
                "/seed-calendar-events-permission",
            }:
                # UUID parsing keeps this disposable-fixture SQL independent of input text.
                directory_id, user_id, connector_id, connection_id = [
                    str(uuid.UUID(data[key]))
                    for key in ["directory", "user", "connector", "connection"]
                ]
                assert database.startswith("customer_ui_fixture_")
                scope = (
                    "https://www.googleapis.com/auth/calendar.readonly"
                    if self.path == "/seed-calendar-events-permission"
                    else "https://www.googleapis.com/auth/calendar.freebusy"
                )
                foundation.sql(
                    container,
                    database,
                    "INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,consent_scopes,status) "
                    f"VALUES('{directory_id}','{connection_id}','{user_id}','{connector_id}','fixture-account',"
                    f"ARRAY['openid','{scope}'],ARRAY['openid','{scope}'],'ready')",
                )
                foundation.sql(
                    container,
                    database,
                    f"UPDATE customer_connections SET account_email='provider-account@example.test' WHERE identity_directory_id='{directory_id}' AND user_id='{user_id}' AND connector_id='{connector_id}' AND upstream_subject='fixture-account'",
                )
            elif self.path == "/age-connection-customer-session":
                directory_id, user_id = [
                    str(uuid.UUID(data[key])) for key in ["directory", "user"]
                ]
                assert database.startswith("customer_ui_fixture_")
                foundation.sql(
                    container,
                    database,
                    "UPDATE customer_user_sessions SET issued_at_seconds="
                    "floor(extract(epoch FROM clock_timestamp()))::bigint-360 "
                    f"WHERE identity_directory_id='{directory_id}' AND user_id='{user_id}'",
                )
            elif self.path == "/set-agent-connection-status":
                directory_id, connection_id = [
                    str(uuid.UUID(data[key])) for key in ["directory", "connection"]
                ]
                status = data["status"]
                assert status in {"ready", "reconnect_required"}
                assert database.startswith("customer_ui_fixture_")
                foundation.sql(
                    container,
                    database,
                    "UPDATE customer_connections SET status='"
                    + status
                    + "' WHERE identity_directory_id='"
                    + directory_id
                    + "' AND id='"
                    + connection_id
                    + "'",
                )
            else:
                protocol.STATE.update(data)
            self.send_response(204)
            self.end_headers()

        def do_GET(self):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            recipient = query.get("recipient", [""])[0]
            values = []
            for message in protocol.MESSAGES:
                if recipient and recipient in str(message.get("To", "")):
                    part = message.get_body(preferencelist=("plain",))
                    text = part.get_content() if part else str(message)
                    values.extend(re.findall(r"http://[^\s<>]+", text))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(values).encode())

    control = ThreadingHTTPServer(("127.0.0.1", control_port), Control)
    smtp = protocol.Controller(protocol.Mail(), hostname="127.0.0.1", port=smtp_port)
    processes = []
    foundation.sql(container, "postgres", f"CREATE DATABASE {database}")
    try:
        smtp.start()
        for server in [control, provider, rp]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        with tempfile.TemporaryFile() as logs:
            for command, cwd, port in [
                ([str(ROOT / "target/debug/customer-identity-api")], ROOT, api_port),
                (
                    ["node", "scripts/start.mjs"],
                    ROOT / "apps/customer-identity-ui",
                    ui_port,
                ),
            ] + (
                [
                    (
                        ["node", "scripts/customer-ui-gateway-fixture.mjs"],
                        ROOT,
                        gateway_port,
                    )
                ]
                if mounted
                else []
            ):
                process = subprocess.Popen(
                    command, cwd=cwd, env=env, stdout=logs, stderr=logs
                )
                processes.append(process)
                if mounted and port == gateway_port:
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        assert process.poll() is None, "gateway fixture exited"
                        try:
                            if (
                                foundation.request(port, "/gateway/health/live")[0]
                                == 200
                            ):
                                break
                        except (OSError, urllib.error.URLError):
                            pass
                        time.sleep(0.05)
                    else:
                        raise AssertionError(
                            "gateway fixture startup deadline exceeded"
                        )
                else:
                    foundation.wait_ready(process, port)
            try:
                subprocess.run(
                    [
                        "vp",
                        "exec",
                        "playwright",
                        "test",
                        "--config",
                        "apps/customer-identity-ui/playwright.config.ts",
                        *(
                            ["--grep", os.environ["CUSTOMER_UI_TEST_GREP"]]
                            if os.environ.get("CUSTOMER_UI_TEST_GREP")
                            else []
                        ),
                    ],
                    cwd=ROOT,
                    env=env,
                    check=True,
                    timeout=600,
                )
                if not mounted:
                    runtime_checks(env, processes, logs, foundation, ui_port, api_port)
                else:
                    print(
                        "Mounted gateway fixture browser checks passed; standalone runtime fault checks are separate."
                    )
            except subprocess.CalledProcessError:
                logs.seek(0)
                for line in logs.read().decode(errors="replace").splitlines():
                    if line.startswith('{"event":"external_callback_failed"'):
                        print(line)
                raise
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for server in [control, provider, rp]:
            server.shutdown()
            server.server_close()
        smtp.stop()
        foundation.sql(container, "postgres", f"DROP DATABASE {database} WITH (FORCE)")


if __name__ == "__main__":
    main()
