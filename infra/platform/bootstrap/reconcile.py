"""Reconcile stale generated configuration only after proving owned resources absent."""

import http.client
import json
import socket
import urllib.parse
from pathlib import Path


class Docker(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect("/var/run/docker.sock")


def reconcile():
    target = Path("/workspace/docker-compose.override.yml")
    material = Path("/managed-material")
    if material.exists() and any(material.iterdir()):
        raise SystemExit(
            "Retained managed material requires operator recovery before platform initialization"
        )
    if not target.exists():
        return
    try:
        metadata = json.loads(target.read_text())["x-auth360-managed"]
        if metadata["owner"] != "auth360-platform-managed-v1":
            raise ValueError()
        filters = urllib.parse.urlencode(
            {
                "filters": json.dumps(
                    {"label": ["auth360.installation=" + metadata["installation"]]}
                )
            }
        )
        docker = Docker("localhost", timeout=5)
        for endpoint in ["/containers/json?all=1&", "/volumes?"]:
            docker.request("GET", endpoint + filters)
            response = docker.getresponse()
            if response.status != 200:
                raise ValueError()
            data = json.loads(response.read(1024 * 1024))
            resources = data if isinstance(data, list) else data.get("Volumes")
            if resources:
                raise ValueError()
        docker.close()
        target.unlink()
    except (KeyError, ValueError, OSError, http.client.HTTPException):
        raise SystemExit(
            "Managed resources or ambiguous ownership prevent automatic reset reconciliation"
        ) from None
