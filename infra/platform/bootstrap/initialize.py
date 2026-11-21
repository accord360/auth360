"""Generate persistent local authentication material once, inside Compose."""

import fcntl
import json
import os
import secrets
import uuid
from pathlib import Path

from argon2 import PasswordHasher

ROOT = Path("/secrets")
ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
with (ROOT / ".initialize.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    marker = ROOT / "installation.json"
    if marker.exists():
        state = json.loads(marker.read_text())
        if state.get("product") != "auth360-platform-auth":
            raise SystemExit("Authentication secret volume ownership mismatch")
        required = [
            "database-password",
            "admin-session-key",
            "user-session-key",
            "challenge-key",
            "delivery-key",
            "signing-key",
            "ui-session-key",
            "bootstrap-verifier",
            "bootstrap-password",
            "operator-password",
        ]
        if not all((ROOT / name).is_file() for name in required):
            raise SystemExit(
                "Incomplete authentication material: operator recovery required"
            )
    else:
        # Never overwrite partial initialization. Files are individually durable;
        # a crash requires explicit operator inspection, not secret regeneration.
        if any(p.name != ".initialize.lock" for p in ROOT.iterdir()):
            raise SystemExit(
                "Partial authentication initialization: operator recovery required"
            )
        values = {
            name: secrets.token_urlsafe(32)
            for name in [
                "database-password",
                "admin-session-key",
                "user-session-key",
                "challenge-key",
                "delivery-key",
                "signing-key",
                "ui-session-key",
                "bootstrap-password",
                "operator-password",
            ]
        }
        values["bootstrap-verifier"] = PasswordHasher(
            time_cost=2, memory_cost=19456, parallelism=1
        ).hash(values["bootstrap-password"])
        for name, value in values.items():
            private = name in ("bootstrap-password", "operator-password")
            fd = os.open(
                ROOT / name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600 if private else 0o400,
            )
            with os.fdopen(fd, "w") as output:
                output.write(value)
                output.flush()
                os.fsync(output.fileno())
            if not private:
                os.chown(
                    ROOT / name, 1000 if name == "ui-session-key" else 65532, 65532
                )
        with marker.open("x") as output:
            json.dump(
                {"product": "auth360-platform-auth", "id": str(uuid.uuid4())}, output
            )
            output.flush()
            os.fsync(output.fileno())
    # Reconcile permissions without changing any established secret bytes.
    for name in [
        "database-password",
        "admin-session-key",
        "user-session-key",
        "challenge-key",
        "delivery-key",
        "signing-key",
        "ui-session-key",
        "bootstrap-verifier",
    ]:
        os.chown(ROOT / name, 1000 if name == "ui-session-key" else 65532, 65532)
        os.chmod(ROOT / name, 0o400)
print("Authentication material ready")
