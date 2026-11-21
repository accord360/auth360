"""Prepare fresh installation-only material offline. Never read existing local accounts."""

import argparse
import base64
import json
import os
import secrets
from pathlib import Path

from argon2 import PasswordHasher


def prepare(config, output):
    # Refuse existing/partial output; re-running must not rotate adopted material.
    output.mkdir(mode=0o700, parents=False, exist_ok=False)

    def secret(name, values):
        value = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": name,
                "namespace": "auth360",
                "annotations": {"auth360.io/installation": config["installation"]},
            },
            "type": "Opaque",
            "data": {
                key: base64.b64encode(value.encode()).decode()
                for key, value in values.items()
            },
        }
        fd = os.open(
            output / (name + ".json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

    secret(
        "auth360-runtime",
        {
            name: secrets.token_urlsafe(32)
            for name in ["session-key", "encryption-key", "bff-key"]
        },
    )
    bootstrap = secrets.token_urlsafe(32)
    values = {
        name: secrets.token_urlsafe(32)
        for name in [
            "admin-session-key",
            "user-session-key",
            "challenge-key",
            "delivery-key",
            "ui-session-key",
        ]
    }
    values["administrator-identifier"] = config.get(
        "administrator_identifier", "operator@awwwkshay.com"
    )
    values["bootstrap-verifier"] = PasswordHasher(
        time_cost=2, memory_cost=19456, parallelism=1
    ).hash(bootstrap)
    secret("auth360-login-runtime", values)
    secret(
        "auth360-bootstrap-inputs",
        {
            "bootstrap-password": bootstrap,
            "operator-password": secrets.token_urlsafe(32),
        },
    )
    secret("auth360-bootstrap-state", {})
    secret("auth360-platform-oidc", {})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    prepare(json.loads(args.config.read_text()), args.output)
    print(
        "Private first-install material prepared; retain and back up it with the installation"
    )
