"""Ephemeral, bounded application sessions; credentials never enter graph checkpoints."""

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import SecretStr

from .errors import FlowError

Service = Literal["gmail", "calendar", "salesforce"]


@dataclass(repr=False)
class Tokens:
    access: SecretStr
    refresh: SecretStr | None
    expires: float
    nonce: str
    authorization_id: str | None = None


@dataclass(repr=False)
class Grant:
    tokens: Tokens
    scopes: frozenset[str]


@dataclass(repr=False)
class PendingOAuth:
    state: str
    verifier: SecretStr
    nonce: str
    kind: Literal["login", "gmail", "calendar", "salesforce"]
    subject: str | None
    conversation: str
    digest: str
    scopes: frozenset[str]
    expires: float
    share_email: bool = False


@dataclass(repr=False)
class Session:
    id: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    conversation: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    subject: str | None = None
    expires: float = field(default_factory=lambda: time.time() + 3600)
    active: bool = True
    login_tokens: Tokens | None = None
    pending_oauth: PendingOAuth | None = None
    authentication_restarts: set[str] = field(default_factory=set)
    grants: dict[Service, Grant] = field(default_factory=dict)
    runner: Any = None
    notice: str = ""
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    authority_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def require_current(self) -> None:
        if not self.active or self.expires <= time.time():
            raise FlowError("expired_session", 401)


class Sessions:
    """A single-process example intentionally loses sessions/checkpoints on restart."""

    def __init__(self, ttl: int = 3600):
        self.ttl = ttl
        self.values: dict[str, Session] = {}

    def find(self, identifier: str | None) -> Session | None:
        for key, session in list(self.values.items()):
            if session.expires <= time.time():
                session.active = False
                del self.values[key]
        return self.values.get(identifier or "")

    def new(self, subject: str | None = None) -> Session:
        self.find(None)
        if len(self.values) >= 100:
            raise FlowError("capacity", 503)
        session = Session(subject=subject, expires=time.time() + self.ttl)
        self.values[session.id] = session
        return session

    def discard(self, session: Session) -> None:
        session.active = False
        session.pending_oauth = None
        self.values.pop(session.id, None)
