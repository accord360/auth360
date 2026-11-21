"""Controlled dependencies, never selected by the production entrypoint."""

import base64
import hashlib
import json
import time
from pathlib import Path
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr

from sales_genie.config import Config
from sales_genie.transport import JsonTransport


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return Config(
        _env_file=None,
        environment="local",
        public_origin="http://localhost:3022",
        issuer=f"http://localhost:3003/directories/{uuid4()}",
        client_id=uuid4(),
        calendar_connector_id=uuid4(),
        gmail_connector_id=uuid4(),
        client_secret=SecretStr("private-client-canary"),
        journal_path=tmp_path / "private" / "operations.sqlite",
    )


class IdentityFixture:
    def __init__(self, config: Config):
        self.config = config
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.codes = {}
        self.access = {}
        self.grants = {}
        self.claim_changes = {}
        self.info_subject = None
        self.revoked = []
        self.broker_scopes = None
        self.refresh_enabled = False
        self.last_result = None
        self.requests = []
        self.transport = JsonTransport(
            httpx.AsyncClient(transport=httpx.MockTransport(self.handle))
        )

    def authorize(self, url: str, subject: str = "customer-one") -> tuple[str, str]:
        query = parse_qs(url.split("?", 1)[1])
        assert query["code_challenge_method"] == ["S256"]
        code = str(uuid4())
        self.codes[code] = (query, subject)
        return query["state"][0], code

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path.endswith("openid-configuration"):
            issuer = self.config.issuer
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": issuer + "/oauth/authorize",
                    "token_endpoint": issuer + "/oauth/token",
                    "userinfo_endpoint": issuer + "/oidc/userinfo",
                    "jwks_uri": issuer + "/jwks",
                },
            )
        if path.endswith("/jwks"):
            public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
            return httpx.Response(
                200, json={"keys": [{**public, "kid": "test-key", "alg": "RS256"}]}
            )
        if path.endswith("/oauth/token"):
            fields = parse_qs(request.content.decode())
            expected = (
                "Basic "
                + base64.b64encode(
                    (str(self.config.client_id) + ":private-client-canary").encode()
                ).decode()
            )
            assert request.headers["authorization"] == expected
            if fields.get("grant_type") != ["authorization_code"]:
                if not self.refresh_enabled:
                    return httpx.Response(503, json={})
                result = dict(self.last_result)
                old_access = result["access_token"]
                new_access = "local-access-canary-rotated"
                self.access[new_access] = self.access[old_access]
                result["access_token"] = new_access
                result["refresh_token"] = "local-refresh-canary-rotated"
                identifier = result.get("provider_authorization_id")
                if identifier:
                    self.grants[identifier] = (new_access, self.grants[identifier][1])
                return httpx.Response(200, json=result)
            query, subject = self.codes.pop(fields["code"][0])
            challenge = (
                base64.urlsafe_b64encode(
                    hashlib.sha256(fields["code_verifier"][0].encode()).digest()
                )
                .decode()
                .rstrip("=")
            )
            assert query["code_challenge"] == [challenge]
            assert fields["redirect_uri"] == [self.config.callback]
            access = "local-access-canary-" + str(uuid4())
            self.access[access] = subject
            claims = {
                "iss": self.config.issuer,
                "aud": str(self.config.client_id),
                "sub": subject,
                "nonce": query["nonce"][0],
                "exp": int(time.time()) + 300,
                "iat": int(time.time()),
                **self.claim_changes,
            }
            result = {
                "access_token": access,
                "refresh_token": "local-refresh-canary",
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": jwt.encode(
                    claims, self.key, algorithm="RS256", headers={"kid": "test-key"}
                ),
            }
            if "provider_scope" in query:
                identifier = str(uuid4())
                self.grants[identifier] = (access, query["provider_scope"][0])
                result["provider_authorization_id"] = identifier
            self.last_result = result
            return httpx.Response(200, json=result)
        if path.endswith("/oidc/userinfo"):
            access = request.headers["authorization"].removeprefix("Bearer ")
            return httpx.Response(200, json={"sub": self.info_subject or self.access[access]})
        if path.endswith("/oauth/revoke"):
            self.revoked.append(request.content)
            return httpx.Response(200, json={})
        if path.endswith("/access-token"):
            identifier = path.split("/")[-2]
            if identifier not in self.grants:
                return httpx.Response(403, json={})
            access, scopes = self.grants[identifier]
            assert json.loads(request.content) == {"subject_token": access}
            return httpx.Response(
                200,
                json={
                    "access_token": "google-access-canary",
                    "token_type": "Bearer",
                    "scope": self.broker_scopes or scopes,
                    "expires_in": 3600,
                    "authorization_expires_in": 120,
                },
            )
        raise AssertionError(str(request.url))


@pytest.fixture
def identity(config: Config) -> IdentityFixture:
    return IdentityFixture(config)
