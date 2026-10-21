#!/usr/bin/env python3
"""Verify the Node SSR image through a trusted local TLS proxy and delayed API.

Only synthetic local upstream responses are used. Requires Docker and OpenSSL;
the generated certificate is trusted only by this process, never system-wide.
"""

import argparse
import concurrent.futures
import http.client
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def docker(*args):
    return subprocess.run(
        ["docker", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def request(
    host, target_port, path, method="GET", body=None, headers=None, context=None
):
    connection = (
        http.client.HTTPSConnection(host, target_port, timeout=12, context=context)
        if context
        else http.client.HTTPConnection(host, target_port, timeout=12)
    )
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


@contextmanager
def serve(handler, host="127.0.0.1", context=None):
    server = ThreadingHTTPServer((host, 0), handler)
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


@contextmanager
def image(image_name, config):
    name, local_port = "auth360-web-runtime-" + uuid.uuid4().hex[:12], port()
    args = [
        "run",
        "--detach",
        "--name",
        name,
        "--add-host",
        "host.docker.internal:host-gateway",
        "-p",
        f"127.0.0.1:{local_port}:3000",
    ]
    for key, value in config.items():
        args.extend(["-e", f"{key}={value}"])
    docker(*args, image_name)
    try:
        for _ in range(100):
            try:
                request("127.0.0.1", local_port, "/health")
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Node image did not accept requests")
        yield name, local_port
    finally:
        docker("rm", "--force", name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="auth360-web-migration-check:latest")
    args = parser.parse_args()
    delayed, started = threading.Event(), threading.Event()
    correlations = []

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            correlations.append(self.headers.get("X-Request-ID"))
            if delayed.is_set():
                started.set()
                time.sleep(2)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ready")

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            correlations.append(self.headers.get("X-Request-ID"))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "session_handle": "mss." + "a" * 43,
                        "session_expires_at": (
                            datetime.now(UTC) + timedelta(minutes=10)
                        ).isoformat(),
                    }
                ).encode()
            )

    with (
        serve(Upstream, "0.0.0.0") as api_port,
        tempfile.TemporaryDirectory(prefix="auth360-tls-") as temporary,
    ):
        cert, key = Path(temporary) / "cert.pem", Path(temporary) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
            ],
            check=True,
            capture_output=True,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        trusted = ssl.create_default_context(cafile=str(cert))
        destination = [0]

        class Proxy(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.forward()

            def do_POST(self):
                self.forward()

            def forward(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                status, headers, payload = request(
                    "127.0.0.1",
                    destination[0],
                    self.path,
                    self.command,
                    body,
                    dict(self.headers),
                )
                self.send_response(status)
                for name, value in headers:
                    if name.lower() not in {
                        "connection",
                        "transfer-encoding",
                        "content-length",
                    }:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        with serve(Proxy, context=tls) as public_port:
            origin = f"https://localhost:{public_port}"
            config = {
                "ENVIRONMENT": "prod",
                "API_URL": f"http://host.docker.internal:{api_port}",
                "AUTH360_UI_ACCESS_MODE": "management",
                "AUTH360_UI_SECURE_COOKIES": "true",
                "AUTH360_PUBLIC_UI_ORIGIN": origin,
            }
            for mode in ("management", "standalone"):
                values = {**config, "AUTH360_UI_ACCESS_MODE": mode}
                if mode == "standalone":
                    values["AUTH360_UI_STANDALONE_REALM_ID"] = "rlm_runtime_check"
                with image(args.image, values) as (name, local_port):
                    destination[0] = local_port
                    correlation = str(uuid.uuid4())
                    status, headers, _ = request(
                        "localhost",
                        public_port,
                        "/ready",
                        headers={"X-Request-ID": correlation},
                        context=trusted,
                    )
                    assert (
                        status == 200 and dict(headers)["x-request-id"] == correlation
                    )
                    assert correlation in correlations
                    assert (
                        request("localhost", public_port, "/", context=trusted)[0]
                        == 200
                    )
                    status, headers, body = request(
                        "localhost",
                        public_port,
                        "/auth/authenticate",
                        "POST",
                        "email=runtime%40example.test&password=Synthetic-Aa1%21",
                        {
                            "Origin": origin,
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                        trusted,
                    )
                    cookies = [
                        value for key, value in headers if key.lower() == "set-cookie"
                    ]
                    assert status == 303 and len(cookies) == 2
                    assert all(
                        "Secure" in value and "SameSite=Lax" in value
                        for value in cookies
                    )
                    assert any("HttpOnly" in value for value in cookies)
                    assert b"mss." not in body
                    assert (
                        request(
                            "localhost",
                            public_port,
                            "/auth/authenticate",
                            "POST",
                            "",
                            {
                                "Origin": "https://untrusted.example",
                                "X-Forwarded-Host": "untrusted.example",
                            },
                            trusted,
                        )[0]
                        == 403
                    )
                    delayed.set()
                    with concurrent.futures.ThreadPoolExecutor() as executor:
                        pending = executor.submit(
                            request, "localhost", public_port, "/ready", context=trusted
                        )
                        assert started.wait(timeout=5)
                        docker("stop", "--time", "30", name)
                        assert pending.result()[0] == 200
                    assert (
                        docker("inspect", "--format", "{{.State.ExitCode}}", name)
                        == "0"
                    )
                    delayed.clear()
                    started.clear()
                    print(
                        f"PASS: {mode} TLS origin, SSR, secure cookies, CSRF, correlation and graceful drain"
                    )
            for invalid in (
                {"NODE_ENV": "production"},
                {**config, "AUTH360_UI_ACCESS_MODE": "standalone"},
            ):
                with image(args.image, invalid) as (_, local_port):
                    assert request("127.0.0.1", local_port, "/ready")[0] == 503
                    assert request("127.0.0.1", local_port, "/console")[0] == 503
            print(
                "PASS: missing production/standalone configuration fails readiness and protected traffic"
            )


if __name__ == "__main__":
    main()
