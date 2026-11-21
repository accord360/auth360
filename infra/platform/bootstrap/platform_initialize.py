"""Initialize platform-only material without sharing authentication-product keys."""

import fcntl
import os
import secrets
import uuid
from pathlib import Path

root = Path("/platform-config")
root.mkdir(parents=True, exist_ok=True)
with (root / ".initialize.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    marker = root / "installation-id"
    names = [
        "database-password",
        "database-url",
        "session-key",
        "encryption-key",
        "bff-key",
    ]
    if marker.exists():
        uuid.UUID(marker.read_text())
        if not all((root / name).is_file() for name in names):
            raise SystemExit("Incomplete platform material: operator recovery required")
        if (
            not (root / "database-url")
            .read_text()
            .endswith("@platform-postgres:5432/auth360")
        ):
            raise SystemExit(
                "Legacy platform database configuration: migrate or explicitly reset before shared-schema startup"
            )
    else:
        from reconcile import reconcile

        reconcile()
        if any(p.name != ".initialize.lock" for p in root.iterdir()):
            raise SystemExit(
                "Partial platform initialization: operator recovery required"
            )
        values = {
            name: secrets.token_urlsafe(32)
            for name in [
                "database-password",
                "session-key",
                "encryption-key",
                "bff-key",
            ]
        }
        values["database-url"] = (
            "postgres://platform:"
            + values["database-password"]
            + "@platform-postgres:5432/auth360"
        )
        values["installation-id"] = str(uuid.uuid4())
        for name, value in values.items():
            fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(fd, "w") as output:
                output.write(value)
                output.flush()
                os.fsync(output.fileno())
            os.chown(root / name, 65532, 1000 if name == "bff-key" else 65532)
            if name == "bff-key":
                os.chmod(root / name, 0o440)
print("Platform material ready")

# Recover non-secret routing inventory on ordinary restart and clear it after reset.
import json
route_root = Path("/platform-routes")
route_root.mkdir(parents=True, exist_ok=True)
manifest = Path("/workspace/docker-compose.override.yml")
records = []
if manifest.exists():
    metadata = json.loads(manifest.read_text())["x-auth360-managed"]
    if metadata["installation"] != marker.read_text() or metadata["owner"] != "auth360-platform-managed-v1":
        raise SystemExit("Routing inventory ownership mismatch")
    records = metadata["records"]
route_tmp = route_root / "routes.tmp"
route_tmp.write_text(json.dumps({"deployments": [r["id"] for r in records if not r["retired"]]}))
route_tmp.chmod(0o644)
route_tmp.replace(route_root / "routes.json")
