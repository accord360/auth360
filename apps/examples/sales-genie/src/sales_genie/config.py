"""Validated private settings loaded by Pydantic from environment, .env and secret files."""

import re
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigError(ValueError):
    """Names invalid configuration fields without echoing credential values."""


def trusted_url(value: str, *, local: bool, origin_only: bool = False) -> str:
    parsed = urlsplit(value)
    allowed = parsed.scheme == "https" or (
        local and parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    )
    if (
        not allowed
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or (origin_only and parsed.path not in {"", "/"})
        or any(part in {".", ".."} for part in parsed.path.split("/"))
    ):
        raise ValueError("Use a trusted HTTPS URL; loopback HTTP requires local mode")
    _ = parsed.port
    return value.rstrip("/")


class Config(BaseSettings):
    """Backend-only configuration. Credentials are excluded from repr and serialization.

    Environment overrides .env, which overrides mounted secret files. In Docker,
    /run/secrets/SALES_GENIE_CLIENT_SECRET and SALES_GENIE_GEMINI_API_KEY are
    supported directly through Pydantic's built-in secrets source.
    """

    model_config = SettingsConfigDict(
        env_prefix="SALES_GENIE_",
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        secrets_dir="/run/secrets" if Path("/run/secrets").is_dir() else None,
    )

    environment: Literal["local", "production"] = "production"
    public_origin: str = "http://localhost:3022"
    issuer: str
    api_url: str = ""
    api_transport: Literal["public_https", "kubernetes"] = "public_https"
    auth_ui_origin: str = ""
    signup_url: str = ""
    client_id: UUID
    calendar_connector_id: UUID
    gmail_connector_id: UUID
    salesforce_connector_id: UUID | None = None
    salesforce_origin: str = ""
    client_secret: SecretStr = Field(repr=False, exclude=True)
    gemini_api_key: SecretStr | None = Field(default=None, repr=False, exclude=True)
    gemini_model: str = ""
    journal_path: Path = Path("data/operations.sqlite")
    session_seconds: int = Field(default=3600, ge=60, le=3600)
    calendar_provider_scopes: frozenset[str] = frozenset(
        {
            "openid",
            "https://www.googleapis.com/auth/calendar.freebusy",
            "https://www.googleapis.com/auth/calendar.readonly",
        }
    )
    gmail_provider_scopes: frozenset[str] = frozenset(
        {
            "openid",
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.compose",
        }
    )

    @field_validator("calendar_provider_scopes", "gmail_provider_scopes")
    @classmethod
    def provider_permissions(cls, value: frozenset[str]) -> frozenset[str]:
        if (
            "openid" not in value
            or len(value) > 20
            or any(
                not scope
                or len(scope) > 256
                or not scope.isascii()
                or any(char.isspace() or ord(char) < 33 for char in scope)
                for scope in value
            )
        ):
            raise ValueError(
                "Configure a bounded explicit provider permission set including openid"
            )
        return value

    @field_validator("client_secret", "gemini_api_key")
    @classmethod
    def bounded_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            raw = value.get_secret_value()
            if not 8 <= len(raw) <= 8192 or any(ord(char) < 32 for char in raw):
                raise ValueError("A bounded single-line credential is required")
        return value

    @field_validator("gemini_model")
    @classmethod
    def model_identifier(cls, value: str) -> str:
        if value and not re.fullmatch(r"gemini-[A-Za-z0-9._-]{1,100}", value):
            raise ValueError("Select a tool-capable Gemini model identifier")
        return value

    @model_validator(mode="after")
    def validate_endpoints(self) -> Self:
        local = self.environment == "local"
        origin = trusted_url(self.public_origin, local=local, origin_only=True)
        issuer = trusted_url(self.issuer, local=local)
        match = re.fullmatch(r"(.+)/directories/([0-9a-fA-F-]{36})", issuer)
        if not match:
            raise ValueError("Use the exact Auth360 directory issuer")
        UUID(match[2])
        if self.api_transport == "kubernetes":
            private = re.fullmatch(
                r"http://ci-([0-9a-f-]{36})-api\.auth360-managed\.svc(?:\.cluster\.local)?:3002",
                self.api_url,
            )
            if (
                not private
                or str(UUID(private[1])) != private[1]
                or urlsplit(issuer).hostname.split(".")[0] != private[1]
            ):
                raise ValueError(
                    "Kubernetes transport requires this deployment's fixed private API service "
                    "and public issuer"
                )
            api = self.api_url
        else:
            api = trusted_url(self.api_url or match[1], local=local)
        auth_ui = trusted_url(
            self.auth_ui_origin or f"{urlsplit(issuer).scheme}://{urlsplit(issuer).netloc}",
            local=local,
            origin_only=True,
        )
        signup = trusted_url(self.signup_url, local=local) if self.signup_url else ""
        if signup and (
            not signup.startswith(auth_ui + "/")
            or not urlsplit(signup).path.endswith(f"/identity-directories/{match[2]}/signup")
        ):
            raise ValueError("Use this directory's signup page on the trusted Auth360 UI origin")
        if self.calendar_connector_id == self.gmail_connector_id:
            raise ValueError("Use separate Gmail and Calendar connectors")
        if bool(self.salesforce_connector_id) != bool(self.salesforce_origin):
            raise ValueError("Configure both Salesforce connector and My Domain origin")
        if self.salesforce_connector_id:
            if self.salesforce_connector_id in {
                self.calendar_connector_id,
                self.gmail_connector_id,
            }:
                raise ValueError("Use a separate Salesforce connector")
            salesforce = trusted_url(self.salesforce_origin, local=False, origin_only=True)
            parsed = urlsplit(salesforce)
            if not re.fullmatch(
                r"[a-zA-Z0-9.-]+\.my\.salesforce\.com", parsed.hostname or ""
            ) or parsed.port not in {None, 443}:
                raise ValueError("Use a Salesforce HTTPS My Domain origin")
            object.__setattr__(self, "salesforce_origin", salesforce)
        object.__setattr__(self, "public_origin", origin)
        object.__setattr__(self, "issuer", issuer)
        object.__setattr__(self, "api_url", api)
        object.__setattr__(self, "auth_ui_origin", auth_ui)
        object.__setattr__(self, "signup_url", signup)
        return self

    @property
    def origin(self) -> str:
        return self.public_origin

    @property
    def directory(self) -> UUID:
        return UUID(self.issuer.rsplit("/", 1)[1])

    @property
    def calendar_connector(self) -> UUID:
        return self.calendar_connector_id

    @property
    def gmail_connector(self) -> UUID:
        return self.gmail_connector_id

    @property
    def gemini_key(self) -> SecretStr | None:
        return self.gemini_api_key

    @property
    def callback(self) -> str:
        return self.origin + "/callback"

    @property
    def broker_audience(self) -> str:
        return self.issuer + "/provider-authorizations"

    @property
    def model_configured(self) -> bool:
        return bool(self.gemini_api_key and self.gemini_model)

    @classmethod
    def from_env(
        cls, *, env_file: str | Path | None = ".env", secrets_dir: str | Path | None = None
    ) -> Self:
        try:
            options: dict[str, Any] = {"_env_file": env_file, "_secrets_dir": secrets_dir}
            return cls(**options)
        except (ValidationError, OSError) as error:
            fields: set[str] = set()
            if isinstance(error, ValidationError):
                fields = {
                    str(e["loc"][0])
                    for e in error.errors(include_input=False)
                    if e["loc"] and e["loc"][0] in cls.model_fields
                }
            hint = ", ".join(sorted(fields)) or "trusted endpoints and credential sources"
            raise ConfigError("Configure Sales Genie settings: " + hint) from None
