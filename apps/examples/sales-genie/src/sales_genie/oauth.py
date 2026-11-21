"""Auth360 OAuth client. Model output never chooses identity, endpoints or grant selectors."""

import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import quote_plus

import httpx
import jwt
from authlib.oauth2.client import OAuth2Client
from pydantic import SecretStr

from .config import Config
from .errors import FlowError
from .sessions import Grant, PendingOAuth, Service, Session, Tokens
from .transport import JsonTransport

OPENID = "openid"
CALENDAR = "https://www.googleapis.com/auth/calendar.freebusy"
CALENDAR_READ = "https://www.googleapis.com/auth/calendar.readonly"
GMAIL_READ = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL_COMPOSE = "https://www.googleapis.com/auth/gmail.compose"
SALESFORCE_SCOPES = frozenset({"id", "openid", "refresh_token"})


class NeedConnection(FlowError):
    def __init__(
        self,
        service: Service,
        scopes: frozenset[str],
        *,
        renew: bool = False,
        broker_denied: bool = False,
    ):
        super().__init__("connection_required", 409)
        self.service = service
        self.scopes = scopes
        self.renew = renew
        self.broker_denied = broker_denied


def _bounded_string(value: Any, maximum: int = 16384) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise FlowError("invalid_callback", 400)
    return value


class Auth360:
    def __init__(self, config: Config, transport: JsonTransport):
        self.config = config
        self.transport = transport

    def api(self, path: str) -> str:
        return self.config.api_url + path

    def protocol(self, suffix: str) -> str:
        return self.api(f"/directories/{self.config.directory}/{suffix}")

    def basic(self) -> httpx.BasicAuth:
        return httpx.BasicAuth(
            quote_plus(str(self.config.client_id)),
            quote_plus(self.config.client_secret.get_secret_value()),
        )

    async def discovery(self) -> None:
        metadata = await self.transport.request(
            "GET", self.protocol(".well-known/openid-configuration")
        )
        expected = {
            "issuer": self.config.issuer,
            "authorization_endpoint": self.config.issuer + "/oauth/authorize",
            "token_endpoint": self.config.issuer + "/oauth/token",
            "userinfo_endpoint": self.config.issuer + "/oidc/userinfo",
            "jwks_uri": self.config.issuer + "/jwks",
        }
        if any(metadata.get(key) != value for key, value in expected.items()):
            raise FlowError("invalid_callback", 502)

    async def start(
        self,
        session: Session,
        kind: str,
        *,
        digest: str = "",
        scopes: frozenset[str] = frozenset(),
        expires: float | None = None,
        share_email: bool = False,
        force_login: bool = False,
    ) -> str:
        session.require_current()
        if kind not in {"login", "gmail", "calendar", "salesforce"}:
            raise FlowError("invalid_request")
        if kind == "salesforce" and not self.config.salesforce_connector_id:
            raise FlowError("salesforce_unconfigured")
        if kind != "login" and (not session.subject or OPENID not in scopes):
            raise FlowError("invalid_request")
        if share_email and (kind != "gmail" or GMAIL_READ not in scopes):
            raise FlowError("invalid_request")
        if kind != "login":
            configured = {
                "calendar": self.config.calendar_provider_scopes,
                "gmail": self.config.gmail_provider_scopes,
                "salesforce": SALESFORCE_SCOPES,
            }[kind]
            if not scopes.issubset(configured):
                raise FlowError("invalid_request")
            scopes = configured
        # The agent explicitly requests and discloses the complete service token
        # permission set. Broker delivery still checks the token's actual scopes.
        await self.discovery()
        session.require_current()
        state, verifier, nonce = (secrets.token_urlsafe(32) for _ in range(3))
        pending = PendingOAuth(
            state=state,
            verifier=SecretStr(verifier),
            nonce=nonce,
            kind=cast(Any, kind),
            subject=session.subject,
            conversation=session.conversation,
            digest=digest,
            scopes=scopes,
            expires=min(time.time() + 600, expires or session.expires),
            share_email=share_email,
        )
        client = OAuth2Client(
            None,
            str(self.config.client_id),
            self.config.client_secret.get_secret_value(),
            redirect_uri=self.config.callback,
            code_challenge_method="S256",
            scope="openid profile email" if kind == "login" else "openid",
        )
        extra: dict[str, str] = {"nonce": nonce}
        if kind != "login":
            connector = {
                "gmail": self.config.gmail_connector,
                "calendar": self.config.calendar_connector,
                "salesforce": self.config.salesforce_connector_id,
            }[kind]
            extra.update(
                connector_id=str(connector),
                provider_scope=" ".join(sorted(scopes)),
                resource=self.config.broker_audience,
            )
        if force_login:
            extra["prompt"] = "login"
        url, returned_state = client.create_authorization_url(
            self.config.issuer + "/oauth/authorize",
            state=state,
            code_verifier=verifier,
            **extra,
        )
        if returned_state != state:
            raise FlowError("invalid_callback")
        session.pending_oauth = pending
        return cast(str, url)

    async def identity(self, response: dict[str, Any], nonce: str) -> str:
        try:
            encoded = _bounded_string(response.get("id_token"))
            header = jwt.get_unverified_header(encoded)
            algorithm, kid = header.get("alg"), header.get("kid")
            if (
                algorithm not in {"RS256", "ES256", "EdDSA"}
                or not isinstance(kid, str)
                or len(kid) > 128
                or any(key in header for key in ("jku", "x5u", "jwk", "crit"))
            ):
                raise FlowError("invalid_callback")
            jwks = await self.transport.request("GET", self.protocol("jwks"))
            keys = jwks.get("keys")
            if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
                raise FlowError("invalid_callback")
            matching = [
                key
                for key in keys
                if isinstance(key, dict)
                and key.get("kid") == kid
                and key.get("alg", algorithm) == algorithm
            ]
            if len(matching) != 1:
                raise FlowError("invalid_callback")
            public_key = jwt.PyJWK(matching[0], algorithm=algorithm)
            claims = jwt.decode(
                encoded,
                public_key.key,
                algorithms=[algorithm],
                issuer=self.config.issuer,
                audience=str(self.config.client_id),
                leeway=30,
                options={
                    "require": ["iss", "aud", "exp", "iat", "sub", "nonce"],
                    "strict_aud": True,
                },
            )
            if (
                claims["nonce"] != nonce
                or claims.get("azp", str(self.config.client_id)) != str(self.config.client_id)
                or not isinstance(claims["sub"], str)
                or not 1 <= len(claims["sub"]) <= 256
            ):
                raise FlowError("invalid_callback")
            info = await self.userinfo(_bounded_string(response.get("access_token")))
            if info.get("sub") != claims["sub"]:
                raise FlowError("invalid_callback")
            return claims["sub"]
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise FlowError("invalid_callback") from None

    async def userinfo(self, access: str) -> dict[str, Any]:
        return await self.transport.request(
            "GET", self.protocol("oidc/userinfo"), headers={"Authorization": "Bearer " + access}
        )

    def tokens(self, response: dict[str, Any], nonce: str) -> Tokens:
        expiry = response.get("expires_in")
        if (
            response.get("token_type") != "Bearer"
            or type(expiry) is not int
            or not 1 <= expiry <= 86400
        ):
            raise FlowError("invalid_callback")
        refresh = response.get("refresh_token")
        authorization = response.get("provider_authorization_id")
        if authorization is not None:
            from uuid import UUID

            try:
                authorization = str(UUID(authorization))
            except (ValueError, TypeError, AttributeError):
                raise FlowError("invalid_callback") from None
        return Tokens(
            access=SecretStr(_bounded_string(response.get("access_token"))),
            refresh=SecretStr(_bounded_string(refresh)) if refresh is not None else None,
            expires=time.time() + expiry,
            nonce=nonce,
            authorization_id=authorization,
        )

    async def callback(
        self, session: Session, state: str, code: str | None, *, digest: str = ""
    ) -> tuple[PendingOAuth, str, Tokens]:
        session.require_current()
        pending = session.pending_oauth
        if (
            pending is None
            or not hmac.compare_digest(pending.state, state)
            or pending.expires <= time.time()
            or pending.subject != session.subject
            or pending.conversation != session.conversation
            or pending.digest != digest
        ):
            raise FlowError("invalid_callback")
        # Consume before exchange, including denial and failed/uncertain exchanges.
        session.pending_oauth = None
        if not code:
            raise FlowError("cancelled")
        response = await self.transport.request(
            "POST",
            self.protocol("oauth/token"),
            auth=self.basic(),
            data={
                "grant_type": "authorization_code",
                "code": _bounded_string(code),
                "redirect_uri": self.config.callback,
                "code_verifier": pending.verifier.get_secret_value(),
            },
        )
        try:
            subject = await self.identity(response, pending.nonce)
            session.require_current()
            if pending.subject is not None and subject != pending.subject:
                raise FlowError("changed_customer")
            tokens = self.tokens(response, pending.nonce)
            if pending.kind != "login" and not tokens.authorization_id:
                raise FlowError("invalid_callback")
            return pending, subject, tokens
        except FlowError:
            await self.revoke_response(response)
            raise

    async def restart_authentication(self, session: Session, state: str, digest: str) -> str:
        session.require_current()
        pending = session.pending_oauth
        if (
            pending is None
            or pending.kind == "login"
            or not hmac.compare_digest(pending.state, state)
            or pending.expires <= time.time()
            or pending.subject != session.subject
            or pending.conversation != session.conversation
            or pending.digest != digest
            or digest in session.authentication_restarts
        ):
            raise FlowError("invalid_callback")
        session.pending_oauth = None
        session.authentication_restarts.add(digest)
        return await self.start(
            session,
            pending.kind,
            digest=digest,
            scopes=pending.scopes,
            expires=pending.expires,
            share_email=pending.share_email,
            force_login=True,
        )

    async def revoke_response(self, response: dict[str, Any]) -> None:
        for key in ("refresh_token", "access_token"):
            token = response.get(key)
            if isinstance(token, str) and len(token) <= 16384:
                try:
                    await self.transport.request(
                        "POST",
                        self.protocol("oauth/revoke"),
                        auth=self.basic(),
                        data={"token": token},
                    )
                except FlowError:
                    pass  # Local authority is discarded regardless of upstream availability.

    async def revoke(self, session: Session) -> None:
        bundles = [grant.tokens for grant in session.grants.values()]
        if session.login_tokens:
            bundles.append(session.login_tokens)
        session.grants.clear()
        session.login_tokens = None
        for bundle in bundles:
            await self.revoke_response(
                {
                    "access_token": bundle.access.get_secret_value(),
                    "refresh_token": bundle.refresh.get_secret_value() if bundle.refresh else None,
                }
            )

    async def refresh(self, bundle: Tokens, subject: str) -> Tokens:
        refresh = bundle.refresh
        bundle.refresh = None  # Consume before I/O; uncertain rotation is never replayed.
        if refresh is None:
            raise FlowError("connection_required", 409)
        response = await self.transport.request(
            "POST",
            self.protocol("oauth/token"),
            auth=self.basic(),
            data={"grant_type": "refresh_token", "refresh_token": refresh.get_secret_value()},
        )
        try:
            if await self.identity(response, bundle.nonce) != subject:
                raise FlowError("changed_customer")
            renewed = self.tokens(response, bundle.nonce)
            if renewed.authorization_id != bundle.authorization_id:
                raise FlowError("invalid_callback")
            return renewed
        except FlowError:
            await self.revoke_response(response)
            raise


@dataclass(repr=False)
class ProviderCredential:
    """Short-lived trusted transport material, never a tool argument or result."""

    access: SecretStr = field(repr=False)
    scopes: frozenset[str]
    expires: float
    authorization_expires: float


class Broker:
    def __init__(self, auth: Auth360):
        self.auth = auth

    def require_grant(self, session: Session, service: Service, required: frozenset[str]) -> Grant:
        """Choose a local Connect pause without consuming a credential delivery.

        This is not execution authority: each Google operation still obtains a fresh
        broker decision immediately before dispatch, including revocation checks.
        """
        session.require_current()
        grant = session.grants.get(service)
        if (
            not session.subject
            or grant is None
            or not required.issubset(grant.scopes)
            or not grant.tokens.authorization_id
        ):
            raise NeedConnection(service, required)
        return grant

    async def credential(
        self, session: Session, service: Service, required: frozenset[str]
    ) -> ProviderCredential:
        session.require_current()
        async with session.authority_lock:
            grant = self.require_grant(session, service, required)
            subject = session.subject
            if subject is None:
                raise NeedConnection(service, required)
            if grant.tokens.expires <= time.time() + 30:
                session.grants.pop(service, None)
                try:
                    renewed = await self.auth.refresh(grant.tokens, subject)
                    session.require_current()
                    grant = Grant(renewed, grant.scopes)
                    session.grants[service] = grant
                except FlowError:
                    raise NeedConnection(service, required) from None
            if not grant.tokens.authorization_id:
                session.grants.pop(service, None)
                raise NeedConnection(service, required)
            url = self.auth.api(
                f"/v1/identity-directories/{self.auth.config.directory}/provider-authorizations/{grant.tokens.authorization_id}/access-token"
            )
            try:
                response = await self.auth.transport.request(
                    "POST",
                    url,
                    auth=self.auth.basic(),
                    json={"subject_token": grant.tokens.access.get_secret_value()},
                    conflict_codes={
                        "provider_reconnect_required": "broker_reconnect_required",
                        "provider_consent_required": "broker_consent_required",
                    },
                )
            except FlowError as error:
                if error.status == 429:
                    raise FlowError("broker_rate_limited", 429) from None
                if error.status in {401, 403, 404, 409}:
                    session.grants.pop(service, None)
                    raise NeedConnection(
                        service,
                        required,
                        broker_denied=True,
                        renew=error.code
                        in {"broker_reconnect_required", "broker_consent_required"},
                    ) from None
                raise
            session.require_current()
            scope = response.get("scope")
            expiry = response.get("expires_in")
            local_expiry = response.get("authorization_expires_in")
            if (
                not isinstance(scope, str)
                or len(scope) > 8192
                or type(expiry) is not int
                or not 1 <= expiry <= 86400
                or type(local_expiry) is not int
                or not 1 <= local_expiry <= 86400
                or response.get("token_type") != "Bearer"
                or "refresh_token" in response
            ):
                raise FlowError("provider_unavailable", 502)
            actual = frozenset(scope.split())
            if actual != grant.scopes or not required.issubset(actual):
                session.grants.pop(service, None)
                raise NeedConnection(service, required)
            return ProviderCredential(
                SecretStr(_bounded_string(response.get("access_token"))),
                actual,
                time.time() + expiry,
                time.time() + local_expiry,
            )
