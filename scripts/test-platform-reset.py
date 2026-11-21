"""Rehearse root-profile reset with real stacks in an isolated Compose project.

Uses already-built local images. Never operates on the checkout's live project.
The fixture copies the resolved root configuration, changing only project ownership,
loopback host ports, and the generated-manifest bind directory.
"""

import importlib.util
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=ROOT, capture=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    result = subprocess.run(
        args, cwd=cwd, env=env, check=True, capture_output=capture, text=True
    )
    return result.stdout if capture else None


def wait_ready(directory, names):
    for _ in range(90):
        rows = [
            json.loads(line)
            for line in run(
                "docker",
                "compose",
                "ps",
                "--format",
                "json",
                *names,
                cwd=directory,
                capture=True,
            ).splitlines()
            if line
        ]
        if len(rows) == len(names) and all(
            row["State"] == "running" and row["Health"] == "healthy" for row in rows
        ):
            return
        time.sleep(2)
    raise RuntimeError("Disposable services did not become healthy")


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def resources(kind, project):
    args = [
        "docker",
        kind,
        "ls",
        "-q",
        "--filter",
        "label=com.docker.compose.project=" + project,
    ]
    if kind == "container":
        args.insert(3, "-a")
    return run(*args, capture=True).splitlines()


def verify_fresh_signup(directory, config):
    """Exercise fresh signup, captured activation and login without printing secrets."""
    ports = config["services"]["platform-auth-api"]["ports"]
    api_port = next(p["published"] for p in ports if p["target"] == 3002)
    mail_port = next(p["published"] for p in ports if p["target"] == 8025)
    oidc = json.loads(
        run(
            "docker",
            "compose",
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "cat",
            "platform-material",
            "/platform-config/oidc.json",
            cwd=directory,
            capture=True,
        )
    )
    directory_id = oidc["issuer"].rstrip("/").rsplit("/", 1)[1]
    api = "http://127.0.0.1:" + str(api_port)
    mailbox = "http://127.0.0.1:" + str(mail_port)

    def request(url, body=None):
        req = urllib.request.Request(
            url,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            raw = response.read(1024 * 1024)
            return json.loads(raw) if raw else None

    identifier = "reset-" + uuid.uuid4().hex + "@example.test"
    password = secrets.token_urlsafe(32)
    base = api + "/v1/identity-directories/" + directory_id + "/auth/"
    request(
        base + "signup",
        {
            "identifier": identifier,
            "display_name": "Reset fixture",
            "password": password,
        },
    )
    message = None
    for _ in range(30):
        messages = request(mailbox + "/api/v1/messages")["messages"]
        match = next(
            (m for m in messages if any(r["Address"] == identifier for r in m["To"])),
            None,
        )
        if match:
            message = request(mailbox + "/api/v1/message/" + match["ID"])
            break
        time.sleep(1)
    assert message, "Fresh signup activation email missing"
    link = next(
        url
        for url in re.findall(r"https?://[^\s<>]+", message["Text"])
        if "token=" in url
    )
    token = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)["token"][0]
    request(base + "activation", {"token": token})
    session = request(base + "login", {"identifier": identifier, "password": password})
    assert session["access_token"], "Fresh activated customer cannot sign in"
    print("Fresh post-reset signup, captured activation and customer login passed")


def main():
    spec = importlib.util.spec_from_file_location(
        "manifest", ROOT / "infra/platform/compose_manifest.py"
    )
    manifest = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(manifest)
    project = "auth360-reset-" + uuid.uuid4().hex[:10]
    config = json.loads(
        run(
            "docker",
            "compose",
            "--profile",
            "*",
            "config",
            "--format",
            "json",
            capture=True,
        )
    )
    # Resolve the root file alone, excluding live managed resources from the copy.
    for group in ["services", "networks", "volumes"]:
        config[group] = {
            k: v
            for k, v in config.get(group, {}).items()
            if not k.startswith("customer-")
        }
    config.pop("x-auth360-managed", None)
    config["name"] = "${COMPOSE_PROJECT_NAME}"
    for group in ["volumes", "networks"]:
        for value in config[group].values():
            value.pop("name", None)
    for name, service in config["services"].items():
        if "build" in service and "image" not in service:
            service["image"] = "auth360-" + name + ":latest"
        for port in service.get("ports", []):
            port["published"] = str(unused_port())
        if name == "platform-worker":
            service["environment"]["COMPOSE_PROJECT_NAME"] = project
    images = {
        name: run(
            "docker", "image", "inspect", "--format", "{{.Id}}", image, capture=True
        ).strip()
        for name, image in [
            ("api", "auth360-customer-api:local"),
            ("ui", "auth360-customer-ui:local"),
            ("mail", "axllent/mailpit:v1.27.8"),
            ("database", "postgres:17-alpine"),
        ]
    }
    unrelated = set(
        run(
            "docker",
            "ps",
            "-aq",
            "--filter",
            "label=com.docker.compose.project",
            capture=True,
        ).splitlines()
    )
    with tempfile.TemporaryDirectory(prefix=project + "-", dir=ROOT) as directory_name:
        directory = Path(directory_name)
        for name in ["platform-material", "platform-worker"]:
            for mount in config["services"][name]["volumes"]:
                if mount["target"] == "/workspace":
                    mount["source"] = str(directory)
        (directory / "docker-compose.yml").write_text(json.dumps(config))
        (directory / ".env").write_text(
            "COMPOSE_PROJECT_NAME=" + project + "\nCOMPOSE_PROFILES=*\n"
        )
        os.environ["AUTH360_GATEWAY_ROUTES"] = str(directory / "gateway-routes")
        manifest.ROOT = directory
        manifest.TARGET = directory / "docker-compose.override.yml"
        try:
            run(
                "docker",
                "compose",
                "--profile",
                "app_deps",
                "up",
                "-d",
                "--no-build",
                "platform-auth-bootstrap",
                "platform-auth-ui",
                cwd=directory,
            )
            wait_ready(directory, ["platform-auth-api", "platform-auth-ui"])
            run("docker", "compose", "wait", "platform-auth-bootstrap", cwd=directory)
            installation = run(
                "docker",
                "compose",
                "run",
                "--rm",
                "--no-deps",
                "--entrypoint",
                "cat",
                "platform-material",
                "/platform-config/installation-id",
                cwd=directory,
                capture=True,
            ).strip()
            records = [
                {
                    "id": str(uuid.uuid4()),
                    "workspace": str(uuid.uuid4()),
                    "api_port": 32990 + i,
                    "ui_port": 33990 + i,
                    "retired": False,
                }
                for i in range(3)
            ]
            # Fixture-only material uses the same file/UID contract as the worker.
            program = """import os,secrets,subprocess,sys
from pathlib import Path
from argon2 import PasswordHasher
for identifier in sys.argv[1:]:
 p=Path('/managed-material')/identifier;p.mkdir()
 values={n:secrets.token_urlsafe(32) for n in ['database-password','admin-session-key','user-session-key','challenge-key','delivery-key','signing-key','ui-session-key']}
 values['administrator-identifier']='reset-fixture@example.test'
 values['bootstrap-verifier']=PasswordHasher(time_cost=2,memory_cost=19456,parallelism=1).hash(secrets.token_urlsafe(32))
 for name,value in values.items():
  f=p/name;f.write_text(value);os.chmod(f,0o400);os.chown(f,1000 if name=='ui-session-key' else 65532,65532)
"""
            run(
                "docker",
                "run",
                "--rm",
                "-v",
                project + "_managed-material:/managed-material",
                "--entrypoint",
                "python",
                "auth360-platform-material:latest",
                "-c",
                program,
                *[r["id"] for r in records],
            )
            for record in records:
                manifest.update(record, installation, images)
                names = [
                    "customer-" + record["id"] + "-" + role
                    for role in ["db", "api", "mail", "ui"]
                ]
                if record is records[0]:
                    blocker = project + "-port-conflict"
                    try:
                        run(
                            "docker",
                            "run",
                            "-d",
                            "--name",
                            blocker,
                            "-p",
                            f"127.0.0.1:{record['api_port']}:3002",
                            "--entrypoint",
                            "sleep",
                            images["database"],
                            "120",
                        )
                        conflict = subprocess.run(
                            ["docker", "compose", "up", "-d", "--no-build", *names],
                            check=False,
                            cwd=directory,
                            capture_output=True,
                            text=True,
                        )
                        assert conflict.returncode != 0, (
                            "Docker-side port collision must fail"
                        )
                        assert (
                            "port is already allocated" in conflict.stderr
                            or "address already in use" in conflict.stderr
                        ), "Expected a port allocation failure"
                    finally:
                        run("docker", "rm", "-f", blocker)
                run(
                    "docker",
                    "compose",
                    "up",
                    "-d",
                    "--no-build",
                    *(["--force-recreate"] if record is records[0] else []),
                    *names,
                    cwd=directory,
                )
                wait_ready(directory, names)
                if record is records[0]:
                    run(
                        "docker",
                        "compose",
                        "exec",
                        "-T",
                        names[0],
                        "psql",
                        "-U",
                        "customer",
                        "-d",
                        "customer",
                        "-c",
                        "UPDATE customer_administrators SET display_name = 'retained-after-restart' WHERE normalized_identifier = 'reset-fixture@example.test';",
                        cwd=directory,
                    )
                    run("docker", "compose", "stop", *names, cwd=directory)
                    run(
                        "docker",
                        "compose",
                        "up",
                        "-d",
                        "--no-build",
                        "--force-recreate",
                        *names,
                        cwd=directory,
                    )
                    wait_ready(directory, names)
                    retained = run(
                        "docker",
                        "compose",
                        "exec",
                        "-T",
                        names[0],
                        "psql",
                        "-U",
                        "customer",
                        "-d",
                        "customer",
                        "-Atc",
                        "SELECT display_name FROM customer_administrators WHERE normalized_identifier = 'reset-fixture@example.test'",
                        cwd=directory,
                        capture=True,
                    )
                    assert retained.strip() == "retained-after-restart"
                    print(
                        "Docker-side collision/retry and populated stop/start retention passed"
                    )
            retired = records[-1]
            names = [
                "customer-" + retired["id"] + "-" + role
                for role in ["db", "api", "mail", "ui"]
            ]
            run("docker", "compose", "rm", "--stop", "--force", *names, cwd=directory)
            manifest.update({**retired, "retired": True}, installation, images)
            assert len(resources("volume", project)) >= 7
            run("docker", "compose", "down", "-v", cwd=directory)
            for kind in ["container", "network", "volume"]:
                assert not resources(kind, project), (
                    kind + " leaked after plain down -v"
                )
            assert unrelated.issubset(
                set(run("docker", "ps", "-aq", capture=True).splitlines())
            )
            assert manifest.TARGET.exists(), "Reset must preserve source configuration"
            run(
                "docker",
                "compose",
                "--profile",
                "app_deps",
                "up",
                "-d",
                "--no-build",
                "platform-auth-bootstrap",
                "platform-auth-ui",
                cwd=directory,
            )
            wait_ready(directory, ["platform-auth-api", "platform-auth-ui"])
            run("docker", "compose", "wait", "platform-auth-bootstrap", cwd=directory)
            assert not manifest.TARGET.exists(), (
                "Fresh initialization must reconcile old definitions"
            )
            fresh = run(
                "docker",
                "compose",
                "run",
                "--rm",
                "--no-deps",
                "--entrypoint",
                "cat",
                "platform-material",
                "/platform-config/installation-id",
                cwd=directory,
                capture=True,
            ).strip()
            assert fresh != installation
            verify_fresh_signup(directory, config)
            print(
                "Root reset passed: two active stacks, retired data, all owned resources removed, unrelated resources preserved, fresh app_deps bootstrap succeeded"
            )
        finally:
            run("docker", "compose", "down", "-v", cwd=directory)


if __name__ == "__main__":
    main()
