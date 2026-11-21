"""Retained, optimistic named-Secret state. No cluster-wide discovery or secret logging."""

import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from pathlib import Path


class KubernetesState:
    """Only pre-created, installation-owned state/publication Secrets may be updated."""

    def __init__(self):
        self.namespace = os.environ["AUTH360_BOOTSTRAP_NAMESPACE"]
        self.installation = os.environ["AUTH360_PLATFORM_INSTALLATION_ID"]
        self.name = "auth360-bootstrap-state"
        self.state = self.call("GET", self.name)
        self.verify(self.state)

    def verify(self, value):
        if (
            value["metadata"]["annotations"].get("auth360.io/installation")
            != self.installation
        ):
            raise RuntimeError("Bootstrap state ownership mismatch")

    def call(self, method, name, value=None):
        if name not in ("auth360-bootstrap-state", "auth360-platform-oidc"):
            raise RuntimeError("Unsupported bootstrap secret")
        root = Path("/var/run/secrets/kubernetes.io/serviceaccount")
        token = (root / "token").read_text().strip()
        url = f"https://kubernetes.default.svc/api/v1/namespaces/{self.namespace}/secrets/{name}"
        request = urllib.request.Request(
            url,
            method=method,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
            data=json.dumps(value).encode() if value is not None else None,
        )
        try:
            with urllib.request.urlopen(
                request,
                context=ssl.create_default_context(cafile=str(root / "ca.crt")),
                timeout=8,
            ) as response:
                body = response.read(1048577)
                if len(body) > 1048576:
                    raise RuntimeError("Bootstrap state exceeded bound")
                return json.loads(body)
        except (urllib.error.URLError, ValueError):
            raise RuntimeError(
                "Bootstrap state unavailable or conflicting; retry without rotating credentials"
            ) from None

    def exists(self, name):
        return name in self.state.get("data", {})

    def load(self, name):
        return base64.b64decode(self.state["data"][name], validate=True).decode()

    def save(self, name, value):
        self.state.setdefault("data", {})[name] = base64.b64encode(
            json.dumps(value).encode()
        ).decode()
        self.state = self.call("PUT", self.name, self.state)

    def remove(self, name):
        self.state["data"].pop(name, None)
        self.state = self.call("PUT", self.name, self.state)

    def publish(self, value):
        target = self.call("GET", "auth360-platform-oidc")
        self.verify(target)
        data = {"oidc.json": base64.b64encode(value.encode()).decode()}
        if target.get("data") and target["data"] != data:
            raise RuntimeError("Persisted relying-party publication mismatch")
        if target.get("data") != data:
            target["data"] = data
            self.call("PUT", "auth360-platform-oidc", target)
