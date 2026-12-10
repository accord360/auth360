# /// script
# dependencies = ["aiosmtpd", "cryptography"]
# ///
"""Exercise platform OIDC through real APIs/native hosted UI in disposable fixtures.

Build auth360-api, customer-identity-api and both production UIs first. Select an
explicit disposable PostgreSQL container using CUSTOMER_TEST_POSTGRES_CONTAINER
and CUSTOMER_TEST_POSTGRES_PORT. Never reads or modifies an installed database.
"""

import importlib.util
import json
import os
import re
import secrets
import subprocess
import tempfile
import threading
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def main():
    foundation = module("foundation", "scripts/customer-foundation-smoke.py")
    protocol = module("protocol", "scripts/customer-protocol-smoke.py")
    container = os.environ["CUSTOMER_TEST_POSTGRES_CONTAINER"]
    db_port = os.environ["CUSTOMER_TEST_POSTGRES_PORT"]
    password = urllib.parse.quote(
        os.environ.get("CUSTOMER_TEST_POSTGRES_PASSWORD", "postgres"), safe=""
    )
    databases = ["platform_signin_fixture_" + uuid.uuid4().hex for _ in range(2)]
    api_port, ui_port, platform_api_port, platform_ui_port, smtp_port, mail_port = [
        foundation.free_port() for _ in range(6)
    ]
    identity_api = f"http://127.0.0.1:{api_port}"
    identity_ui = f"http://localhost:{ui_port}"
    platform_ui = f"http://localhost:{platform_ui_port}"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("CUSTOMER_", "AUTH360_", "OTEL_"))
    }
    env.update(
        CUSTOMER_ENVIRONMENT="local",
        CUSTOMER_PUBLIC_ORIGIN=identity_api,
        CUSTOMER_AUTH_UI_ORIGIN=identity_ui,
        CUSTOMER_DATABASE_URL=f"postgres://postgres:{password}@127.0.0.1:{db_port}/{databases[0]}",
        CUSTOMER_BIND_ADDRESS=f"127.0.0.1:{api_port}",
        CUSTOMER_MAIL_TRANSPORT="smtp",
        CUSTOMER_SMTP_HOST="127.0.0.1",
        CUSTOMER_SMTP_PORT=str(smtp_port),
        CUSTOMER_SMTP_SECURITY="local_fixture",
        CUSTOMER_SMTP_FROM="identity@example.test",
        CUSTOMER_SIGNING_BACKEND="local_dev",
        CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER="operator@auth360.local",
        CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER="$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q",
        CUSTOMER_UI_ENVIRONMENT="local",
        CUSTOMER_UI_PUBLIC_ORIGIN=identity_ui,
        API_URL=identity_api,
        CUSTOMER_UI_SESSION_KEYS=secrets.token_urlsafe(32),
        AUTH360_PLATFORM_UI_ENVIRONMENT="local",
        AUTH360_PLATFORM_UI_ORIGIN=platform_ui,
        AUTH360_PLATFORM_API_URL=f"http://127.0.0.1:{platform_api_port}",
        AUTH360_PLATFORM_DATABASE_URL=f"postgres://postgres:{password}@127.0.0.1:{db_port}/{databases[1]}",
        AUTH360_PLATFORM_INSTALLATION_ID=str(uuid.uuid4()),
        AUTH360_PLATFORM_BIND_ADDRESS=f"127.0.0.1:{platform_api_port}",
        AUTH360_ISSUER_INTERNAL_ORIGIN=identity_api,
        HOST="127.0.0.1",
        PLATFORM_FIXTURE_UI=platform_ui,
        PLATFORM_FIXTURE_MAIL=f"http://127.0.0.1:{mail_port}",
    )
    for name in [
        "ADMIN_SESSION_KEY",
        "USER_SESSION_KEY",
        "CHALLENGE_KEY",
        "DELIVERY_ENCRYPTION_KEY",
        "SIGNING_ENCRYPTION_KEY",
    ]:
        env["CUSTOMER_" + name] = secrets.token_urlsafe(32)
    for name in ["SESSION_KEY", "ENCRYPTION_KEY", "BFF_KEYS"]:
        env["AUTH360_PLATFORM_" + name] = secrets.token_urlsafe(32)

    class Mailbox(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            links = []
            for message in protocol.MESSAGES:
                if "platform-customer@example.test" in str(message.get("To", "")):
                    part = message.get_body(preferencelist=("plain",))
                    links.extend(re.findall(r"http://[^\s<>]+", part.get_content()))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(links).encode())

    smtp = protocol.Controller(protocol.Mail(), hostname="127.0.0.1", port=smtp_port)
    mailbox = ThreadingHTTPServer(("127.0.0.1", mail_port), Mailbox)
    processes, created = [], []
    with tempfile.TemporaryDirectory(prefix="platform-signin-") as temporary:
        state = Path(temporary)
        with (state / "process.log").open("w+b") as logs:
            try:
                for database in databases:
                    foundation.sql(container, "postgres", f"CREATE DATABASE {database}")
                    created.append(database)
                smtp.start()
                threading.Thread(target=mailbox.serve_forever, daemon=True).start()

                def launch(command, cwd, port, settings):
                    process = subprocess.Popen(
                        command, cwd=cwd, env=settings, stdout=logs, stderr=logs
                    )
                    processes.append(process)
                    foundation.wait_ready(process, port)

                launch(
                    [str(ROOT / "target/debug/customer-identity-api")],
                    ROOT,
                    api_port,
                    env,
                )
                (state / "bootstrap-password").write_text(" correct café ")
                (state / "operator-password").write_text("fixture operator password")
                bootstrap = dict(
                    env,
                    AUTH360_BOOTSTRAP_STATE_DIRECTORY=str(state),
                    AUTH360_BOOTSTRAP_API_ORIGIN=identity_api,
                    AUTH360_BOOTSTRAP_UI_ORIGIN=platform_ui,
                    AUTH360_BOOTSTRAP_OUTPUT_FILE=str(state / "oidc.json"),
                )
                subprocess.run(
                    ["python3", "infra/platform/bootstrap/configure.py"],
                    cwd=ROOT,
                    env=bootstrap,
                    check=True,
                    timeout=60,
                )
                oidc = json.loads((state / "oidc.json").read_text())
                env["AUTH360_PLATFORM_OIDC_FILE"] = str(state / "oidc.json")
                env["PLATFORM_FIXTURE_DIRECTORY"] = oidc["issuer"].rsplit("/", 1)[1]
                launch(
                    ["node", "scripts/start.mjs"],
                    ROOT / "apps/customer-identity-ui",
                    ui_port,
                    dict(env, PORT=str(ui_port)),
                )
                launch(
                    [str(ROOT / "target/debug/auth360-api")],
                    ROOT,
                    platform_api_port,
                    env,
                )
                launch(
                    ["node", ".output/server/index.mjs"],
                    ROOT / "apps/auth360-ui",
                    platform_ui_port,
                    dict(env, PORT=str(platform_ui_port)),
                )
                subprocess.run(
                    ["node", "scripts/platform-hosted-signin-fixture.mjs"],
                    cwd=ROOT,
                    env=env,
                    check=True,
                    timeout=120,
                )
                print(
                    "Real platform issuer/hosted sign-in/callback/workspaces fixture passed."
                )
            except Exception:
                # Process logs remain local to the temporary fixture; never emit tokens.
                print(
                    "Platform hosted sign-in fixture failed; no production data was used."
                )
                raise
            finally:
                for process in reversed(processes):
                    process.terminate()
                for process in processes:
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                mailbox.shutdown()
                mailbox.server_close()
                smtp.stop()
                for database in created:
                    assert database.startswith("platform_signin_fixture_")
                    foundation.sql(
                        container, "postgres", f"DROP DATABASE {database} WITH (FORCE)"
                    )


if __name__ == "__main__":
    main()
