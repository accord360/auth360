from urllib.parse import parse_qs

import httpx
import pytest

from sales_genie.errors import FlowError
from sales_genie.oauth import (
    CALENDAR,
    CALENDAR_READ,
    GMAIL_COMPOSE,
    GMAIL_READ,
    OPENID,
    Auth360,
    Broker,
    NeedConnection,
)
from sales_genie.sessions import Grant, Session
from sales_genie.transport import JsonTransport


async def test_login_pkce_one_use(identity, config):
    auth = Auth360(config, identity.transport)
    session = Session()
    url = await auth.start(session, "login")
    assert parse_qs(url.split("?", 1)[1])["scope"] == ["openid profile email"]
    assert "prompt" not in parse_qs(url.split("?", 1)[1])
    state, code = identity.authorize(url)
    _, subject, tokens = await auth.callback(session, state, code)
    assert subject == "customer-one"
    assert tokens.refresh is not None
    with pytest.raises(FlowError):
        await auth.callback(session, state, code)


@pytest.mark.parametrize("service,scope", [("gmail", GMAIL_READ), ("calendar", CALENDAR)])
async def test_connect_reuses_eligible_auth360_session(identity, config, service, scope):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    url = await auth.start(session, service, digest="frozen", scopes=frozenset({OPENID, scope}))
    query = parse_qs(url.split("?", 1)[1])
    assert "prompt" not in query
    assert query["resource"] == [config.broker_audience]
    assert set(query["provider_scope"][0].split()) == (
        {OPENID, CALENDAR, CALENDAR_READ}
        if service == "calendar"
        else {OPENID, GMAIL_READ, GMAIL_COMPOSE}
    )
    state, code = identity.authorize(url)
    pending, subject, tokens = await auth.callback(session, state, code, digest="frozen")
    assert pending.kind == service and subject == session.subject
    assert tokens.authorization_id


@pytest.mark.parametrize(
    "claim,value",
    [
        ("nonce", "wrong"),
        ("iss", "https://wrong.example.com"),
        ("aud", "another-app"),
        ("exp", 1),
        ("iat", 9999999999),
    ],
)
async def test_invalid_oidc_claims_fail_closed(identity, config, claim, value):
    auth, session = Auth360(config, identity.transport), Session()
    state, code = identity.authorize(await auth.start(session, "login"))
    identity.claim_changes[claim] = value
    with pytest.raises(FlowError):
        await auth.callback(session, state, code)
    assert session.pending_oauth is None
    assert identity.revoked


async def test_userinfo_and_connected_account_substitution(identity, config):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    scopes = frozenset({OPENID, GMAIL_READ, GMAIL_COMPOSE})
    state, code = identity.authorize(
        await auth.start(session, "gmail", digest="frozen", scopes=scopes), "other-customer"
    )
    with pytest.raises(FlowError, match="changed_customer"):
        await auth.callback(session, state, code, digest="frozen")
    state, code = identity.authorize(await auth.start(session, "login"))
    identity.info_subject = "different-from-jwt"
    with pytest.raises(FlowError, match="invalid_callback"):
        await auth.callback(session, state, code)


@pytest.mark.parametrize(
    "change", ["state", "digest", "subject", "conversation", "expiry", "session"]
)
async def test_callback_bindings(identity, config, change):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    state, code = identity.authorize(
        await auth.start(session, "gmail", digest="frozen", scopes=frozenset({OPENID, GMAIL_READ}))
    )
    digest = "frozen"
    if change == "state":
        state = "wrong"
    if change == "digest":
        digest = "changed"
    if change == "subject":
        session.subject = "other"
    if change == "conversation":
        session.conversation = "other"
    if change == "expiry":
        session.pending_oauth.expires = 1
    if change == "session":
        session.active = False
    count = len(identity.requests)
    with pytest.raises(FlowError):
        await auth.callback(session, state, code, digest=digest)
    assert len(identity.requests) == count


async def test_broker_exact_scopes_revocation_and_real_lifetime(identity, config):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    scopes = frozenset({OPENID, GMAIL_READ, GMAIL_COMPOSE})
    state, code = identity.authorize(await auth.start(session, "gmail", scopes=scopes))
    _, _, tokens = await auth.callback(session, state, code)
    session.grants["gmail"] = Grant(tokens, scopes)
    broker = Broker(auth)
    credential = await broker.credential(session, "gmail", scopes)
    assert credential.expires - credential.authorization_expires > 3000
    identity.broker_scopes = " ".join(scopes) + " https://unexpected.example.com/scope"
    with pytest.raises(NeedConnection):
        await broker.credential(session, "gmail", scopes)
    assert "gmail" not in session.grants


async def test_local_grant_check_never_replaces_broker_revocation_check(identity, config):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    scopes = frozenset({OPENID, GMAIL_READ, GMAIL_COMPOSE})
    state, code = identity.authorize(await auth.start(session, "gmail", scopes=scopes))
    _, _, tokens = await auth.callback(session, state, code)
    session.grants["gmail"] = Grant(tokens, scopes)
    broker = Broker(auth)
    before = len(identity.requests)
    broker.require_grant(session, "gmail", scopes)
    assert len(identity.requests) == before
    identity.grants.clear()  # Authority revoked between graph routing and execution.
    with pytest.raises(NeedConnection):
        await broker.credential(session, "gmail", scopes)
    assert "gmail" not in session.grants


async def test_broker_rate_limit_preserves_connection_without_automatic_retry(identity, config):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    scopes = frozenset({OPENID, GMAIL_READ, GMAIL_COMPOSE})
    state, code = identity.authorize(await auth.start(session, "gmail", scopes=scopes))
    _, _, tokens = await auth.callback(session, state, code)
    grant = Grant(tokens, scopes)
    session.grants["gmail"] = grant
    requests = []

    def limited(request):
        requests.append(request)
        return httpx.Response(429, json={"error": "untrusted-provider-detail"})

    auth.transport = JsonTransport(httpx.AsyncClient(transport=httpx.MockTransport(limited)))
    with pytest.raises(FlowError, match="broker_rate_limited") as error:
        await Broker(auth).credential(session, "gmail", scopes)
    assert error.value.status == 429
    assert len(requests) == 1
    assert session.grants["gmail"] is grant
    await auth.transport.close()


async def test_denial_and_uncertain_refresh_are_consumed(identity, config):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    state, _ = identity.authorize(await auth.start(session, "login"))
    with pytest.raises(FlowError, match="cancelled"):
        await auth.callback(session, state, None)
    assert session.pending_oauth is None
    state, code = identity.authorize(await auth.start(session, "login"))
    _, _, tokens = await auth.callback(session, state, code)
    with pytest.raises(FlowError):
        await auth.refresh(tokens, "customer-one")
    assert tokens.refresh is None
    count = len(identity.requests)
    with pytest.raises(FlowError):
        await auth.refresh(tokens, "customer-one")
    assert len(identity.requests) == count


async def test_bad_signature_and_untrusted_discovery(identity, config):
    from cryptography.hazmat.primitives.asymmetric import rsa

    auth, session = Auth360(config, identity.transport), Session()
    state, code = identity.authorize(await auth.start(session, "login"))
    original = auth.identity

    async def changed_key(response, nonce):
        identity.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return await original(response, nonce)

    auth.identity = changed_key
    with pytest.raises(FlowError, match="invalid_callback"):
        await auth.callback(session, state, code)


async def test_successful_local_refresh_preserves_provider_binding(identity, config):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    scopes = frozenset({OPENID, GMAIL_READ, GMAIL_COMPOSE})
    state, code = identity.authorize(await auth.start(session, "gmail", scopes=scopes))
    _, _, tokens = await auth.callback(session, state, code)
    identifier = tokens.authorization_id
    tokens.expires = 1
    session.grants["gmail"] = Grant(tokens, scopes)
    identity.refresh_enabled = True
    credential = await Broker(auth).credential(session, "gmail", scopes)
    assert credential.access.get_secret_value() == "google-access-canary"
    assert session.grants["gmail"].tokens.authorization_id == identifier
    assert tokens.refresh is None
    assert (
        session.grants["gmail"].tokens.refresh.get_secret_value() == "local-refresh-canary-rotated"
    )


def test_basic_auth_form_encodes_secret_components(identity, config):
    import base64
    from urllib.parse import unquote_plus

    import httpx
    from pydantic import SecretStr

    secret = "secret+with&reserved=characters:%"
    config = config.model_copy(update={"client_secret": SecretStr(secret)})
    auth = Auth360(config, identity.transport)
    request = next(auth.basic().auth_flow(httpx.Request("POST", "https://identity.example.com")))
    client, encoded = (
        base64.b64decode(request.headers["authorization"].split()[1]).decode().split(":", 1)
    )
    assert unquote_plus(client) == str(config.client_id)
    assert unquote_plus(encoded) == secret
    assert "&" not in encoded and "=" not in encoded


async def test_stale_authentication_restarts_once_with_fresh_bound_proofs(identity, config):
    import time

    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    expiry = time.time() + 240
    await auth.start(
        session,
        "gmail",
        digest="task-one",
        scopes=frozenset({OPENID, GMAIL_READ}),
        expires=expiry,
        share_email=True,
    )
    original = session.pending_oauth
    assert original is not None
    restarted = await auth.restart_authentication(session, original.state, "task-one")
    current = session.pending_oauth
    assert current is not None
    assert parse_qs(restarted.split("?", 1)[1])["prompt"] == ["login"]
    assert current.state != original.state
    assert current.nonce != original.nonce
    assert current.verifier != original.verifier
    assert current.expires <= original.expires
    assert current.scopes == original.scopes and current.share_email
    with pytest.raises(FlowError):
        await auth.restart_authentication(session, current.state, "task-one")


@pytest.mark.parametrize("changed", ["state", "subject", "digest", "expiry"])
async def test_authentication_retry_rejects_changed_request(identity, config, changed):
    auth, session = Auth360(config, identity.transport), Session(subject="customer-one")
    await auth.start(session, "calendar", digest="frozen", scopes=frozenset({OPENID, CALENDAR}))
    pending = session.pending_oauth
    assert pending is not None
    state, digest = pending.state, "frozen"
    if changed == "state":
        state = "wrong"
    if changed == "subject":
        session.subject = "another-customer"
    if changed == "digest":
        digest = "another-request"
    if changed == "expiry":
        pending.expires = 1
    with pytest.raises(FlowError):
        await auth.restart_authentication(session, state, digest)


async def test_developer_can_configure_a_narrow_service_profile(identity, config):
    required = frozenset({OPENID, CALENDAR})
    narrow = config.model_copy(update={"calendar_provider_scopes": required})
    auth, session = Auth360(narrow, identity.transport), Session(subject="customer-one")
    url = await auth.start(session, "calendar", scopes=required)
    assert set(parse_qs(url.split("?", 1)[1])["provider_scope"][0].split()) == required
    with pytest.raises(FlowError):
        await auth.start(session, "calendar", scopes=frozenset({OPENID, CALENDAR_READ}))
