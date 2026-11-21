"""Controlled test-only OIDC provider with real ES256 signatures and PKCE checks."""

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def handler(origin):
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_numbers()
    codes = {}

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, data, status=200):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
            if url.path == "/.well-known/openid-configuration":
                return self.reply(
                    {
                        "issuer": origin,
                        "authorization_endpoint": origin + "/authorize",
                        "token_endpoint": origin + "/token",
                        "jwks_uri": origin + "/jwks",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["ES256"],
                        "token_endpoint_auth_methods_supported": ["client_secret_post"],
                        "code_challenge_methods_supported": ["S256"],
                    }
                )
            if url.path == "/jwks":
                return self.reply(
                    {
                        "keys": [
                            {
                                "kty": "EC",
                                "crv": "P-256",
                                "alg": "ES256",
                                "use": "sig",
                                "kid": "fixture",
                                "x": b64(public.x.to_bytes(32)),
                                "y": b64(public.y.to_bytes(32)),
                            }
                        ]
                    }
                )
            if url.path == "/authorize":
                code = secrets.token_urlsafe(24)
                codes[code] = q
                destination = (
                    q["redirect_uri"]
                    + "?"
                    + urllib.parse.urlencode({"code": code, "state": q["state"]})
                )
                self.send_response(303)
                self.send_header("Location", destination)
                self.end_headers()
                return
            return self.reply({}, 404)

        def do_POST(self):
            q = {
                k: v[0]
                for k, v in urllib.parse.parse_qs(
                    self.rfile.read(
                        int(self.headers.get("Content-Length", "0"))
                    ).decode()
                ).items()
            }
            saved = codes.pop(q.get("code", ""), None)
            if (
                not saved
                or q.get("client_secret") != "fixture-provider-secret"
                or q.get("redirect_uri") != saved["redirect_uri"]
                or b64(hashlib.sha256(q.get("code_verifier", "").encode()).digest())
                != saved["code_challenge"]
            ):
                return self.reply({"error": "invalid_grant"}, 400)
            claims = {
                "iss": origin,
                "sub": "fixture-external-subject",
                "aud": saved["client_id"],
                "exp": int(time.time()) + 300,
                "iat": int(time.time()),
                "auth_time": int(time.time()),
                "nonce": saved["nonce"],
                "email": "external@example.test",
                "email_verified": True,
                "name": "External Customer",
            }
            message = (
                b64(
                    json.dumps(
                        {"alg": "ES256", "kid": "fixture", "typ": "JWT"}
                    ).encode()
                )
                + "."
                + b64(json.dumps(claims).encode())
            )
            r, s = utils.decode_dss_signature(
                key.sign(message.encode(), ec.ECDSA(hashes.SHA256()))
            )
            return self.reply(
                {
                    "id_token": message + "." + b64(r.to_bytes(32) + s.to_bytes(32)),
                    "token_type": "Bearer",
                    "access_token": "upstream-never-forwarded",
                }
            )

    return Provider
