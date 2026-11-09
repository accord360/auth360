"""Explicit UI-only pin upgrade; run in a one-shot worker with regular workers stopped.

Both manifests are backed up before replacement. A failed interrupted upgrade
leaves workers fail-closed on mismatched inventories; restore both backups or rerun
after reviewing them. No customer credentials, database images or schemas change.
"""

import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path

import compose_manifest


def docker(*args):
    result = subprocess.run(
        ["docker", *args], check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def atomic(path, value):
    temporary = path.with_suffix(".upgrade-tmp")
    with temporary.open("w") as output:
        json.dump(value, output, sort_keys=True, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)


def main():
    if len(sys.argv) != 2 or not sys.argv[1].startswith("sha256:"):
        raise ValueError("Supply the exact reviewed customer UI image ID")
    project = os.environ["COMPOSE_PROJECT_NAME"]
    active = docker(
        "ps",
        "-q",
        "--filter",
        "label=com.docker.compose.project=" + project,
        "--filter",
        "label=com.docker.compose.service=platform-worker",
        "--filter",
        "label=com.docker.compose.oneoff=False",
    )
    if active:
        raise ValueError("Stop regular platform workers before upgrading pins")
    image = docker("image", "inspect", "--format", "{{.Id}}", sys.argv[1])
    root = Path("/workspace")
    target = root / "docker-compose.override.yml"
    pins_path = Path("/platform-config/image-manifest.json")
    with (root / ".auth360-compose.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = json.loads(target.read_text())
        metadata = old["x-auth360-managed"]
        pins = json.loads(pins_path.read_text())
        if metadata["owner"] != compose_manifest.OWNER or metadata["images"] != pins:
            raise ValueError("Managed inventory mismatch; reconcile before upgrading")
        installation = Path("/platform-config/installation-id").read_text().strip()
        if metadata["installation"] != installation:
            raise ValueError("Installation mismatch")
        replacement = {**pins, "ui": image}
        document = compose_manifest.render(
            installation, metadata["records"], replacement
        )
        for path, value in [(target, old), (pins_path, pins)]:
            backup = path.with_suffix(path.suffix + ".before-ui-upgrade")
            if backup.exists():
                raise ValueError(
                    "Previous upgrade backup exists; retain it offline before another upgrade"
                )
            with backup.open("x") as output:
                json.dump(value, output)
        try:
            atomic(target, document)
            atomic(pins_path, replacement)
            for record in metadata["records"]:
                if not record["retired"]:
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
                        "--wait",
                        "--wait-timeout",
                        "90",
                        *[
                            "customer-" + record["id"] + "-" + role
                            for role in ["db", "api", "mail", "ui"]
                        ],
                    )
        except Exception:
            # Config rollback is safe; any already-replaced UI can be reconciled
            # to the old pin with a targeted Compose up after operator inspection.
            atomic(target, old)
            atomic(pins_path, pins)
            raise
    print(
        "Reviewed UI image pinned and active managed services healthy; restart regular workers"
    )


if __name__ == "__main__":
    main()
