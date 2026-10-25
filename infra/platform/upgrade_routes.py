"""Reviewed same-host UI migration; preserve stopped deployments and all data.

Run with regular workers stopped. Backups contain only image pins and Compose
configuration, never credentials. They must be retained for operator rollback.
"""

import fcntl
import json
import os
import subprocess
import uuid
from pathlib import Path

import compose_manifest


def docker(*args):
    return subprocess.run(
        ["docker", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def atomic(path, value):
    temporary = path.with_suffix(".route-tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def main():
    project = os.environ["COMPOSE_PROJECT_NAME"]
    if docker(
        "ps",
        "-q",
        "--filter",
        f"label=com.docker.compose.project={project}",
        "--filter",
        "label=com.docker.compose.service=platform-worker",
        "--filter",
        "label=com.docker.compose.oneoff=False",
    ):
        raise ValueError("Stop regular workers before migrating routing")
    root = Path("/workspace")
    target = root / "docker-compose.override.yml"
    pins_path = Path("/platform-config/image-manifest.json")
    with (root / ".auth360-compose.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        document = json.loads(target.read_text())
        metadata = document["x-auth360-managed"]
        pins = json.loads(pins_path.read_text())
        installation = Path("/platform-config/installation-id").read_text().strip()
        if (
            metadata["owner"] != compose_manifest.OWNER
            or metadata["images"] != pins
            or metadata["installation"] != installation
        ):
            raise ValueError("Managed inventory ownership mismatch")
        replacement = {
            **pins,
            **{
                kind: docker(
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}",
                    f"auth360-customer-{kind}:local",
                )
                for kind in ["api", "ui"]
            },
        }
        running = set(
            docker(
                "ps",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--format",
                '{{.Label "com.docker.compose.service"}}',
            ).splitlines()
        )
        backup_id = str(uuid.uuid4())
        for path, value in [(target, document), (pins_path, pins)]:
            backup = path.with_name(path.name + ".before-routes-" + backup_id)
            with backup.open("x") as output:
                json.dump(value, output)
        updated = compose_manifest.render(
            installation, metadata["records"], replacement
        )
        atomic(target, updated)
        atomic(pins_path, replacement)
        route_root = Path("/platform-routes")
        route_root.mkdir(parents=True, exist_ok=True)
        atomic(
            route_root / "routes.json",
            {"deployments": [r["id"] for r in metadata["records"] if not r["retired"]]},
        )
        for record in metadata["records"]:
            if record["retired"]:
                continue
            prefix = "customer-" + record["id"]
            services = [
                prefix + "-" + role
                for role in ["api", "mail", "ui"]
                if prefix + "-" + role in running
            ]
            stopped = [prefix + "-" + role for role in ["api", "mail", "ui"] if prefix + "-" + role not in running]
            if stopped:
                docker("compose", "--project-directory", str(root), "-p", project, "up", "--no-start", "--no-build", "--no-deps", *stopped)
            if services:
                docker(
                    "compose",
                    "--project-directory",
                    str(root),
                    "-p",
                    project,
                    "up",
                    "-d",
                    "--no-build",
                    "--no-deps",
                    *services,
                )
    print(
        "Same-host templates and reviewed image pins applied; stopped deployments remain stopped"
    )


if __name__ == "__main__":
    main()
