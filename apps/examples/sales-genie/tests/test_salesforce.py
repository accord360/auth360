"""Identity-only Salesforce checks through real graph/OAuth/broker code and fake providers."""

import time
from urllib.parse import parse_qs, urlencode
from uuid import uuid4

import httpx
import pytest
from conftest import IdentityFixture
from langchain_core.messages import AIMessage
from pydantic import ValidationError
from test_graph import GoogleFixture, ScriptedModel, connect
from test_web import csrf, login

from sales_genie.config import Config
from sales_genie.errors import FlowError
from sales_genie.google import GoogleTools
from sales_genie.graph import Runner
from sales_genie.journal import Journal
from sales_genie.oauth import SALESFORCE_SCOPES, Auth360, Broker
from sales_genie.salesforce import SalesforceTools
from sales_genie.sessions import Session
from sales_genie.tools import SalesforceCheck, permission
from sales_genie.transport import JsonTransport
from sales_genie.web import create_app

ORIGIN = "https://fixture.my.salesforce.com"
PROFILE = {
    "sub": "https://login.salesforce.com/id/00Daaaaaaaaaaaa/005bbbbbbbbbbbb",
    "organization_id": "00Daaaaaaaaaaaa",
    "user_id": "005bbbbbbbbbbbb",
    "preferred_username": "profile-canary@example.test",
    "name": "Salesforce Fixture",
    "access_token": "never-project-provider-fields",
    "urls": {"arbitrary": "https://untrusted.example"},
}


class SalesforceFixture:
    def __init__(self):
        self.requests = []
        self.response = PROFILE.copy()
        self.status = 200
        self.timeout = False
        self.transport = JsonTransport(
            httpx.AsyncClient(transport=httpx.MockTransport(self.handle))
        )

    def handle(self, request):
        self.requests.append(request)
        assert str(request.url) == ORIGIN + "/services/oauth2/userinfo"
        assert request.method == "GET"
        assert request.headers["authorization"] == "Bearer google-access-canary"
        if self.timeout:
            raise httpx.ReadTimeout("secret-upstream-canary")
        return httpx.Response(
            self.status,
            json=self.response,
            headers={"Location": "https://untrusted.example"} if self.status == 302 else {},
        )


@pytest.fixture
def sf_config(config):
    return config.model_copy(
        update={"salesforce_connector_id": uuid4(), "salesforce_origin": ORIGIN}
    )


def setup(config):
    identity = IdentityFixture(config)
    auth = Auth360(config, identity.transport)
    broker = Broker(auth)
    provider = SalesforceFixture()
    session = Session(subject="customer-one")
    model = ScriptedModel([AIMessage("Hello")])
    runner = Runner(
        config,
        session,
        GoogleTools(broker, GoogleFixture().transport),
        Journal(config.journal_path),
        model,
        SalesforceTools(config, broker, provider.transport),
    )
    return identity, auth, provider, session, model, runner


@pytest.mark.parametrize(
    "updates",
    [
        {"salesforce_connector_id": uuid4()},
        {"salesforce_origin": ORIGIN},
        {"salesforce_connector_id": uuid4(), "salesforce_origin": "https://evil.example"},
        {
            "salesforce_connector_id": uuid4(),
            "salesforce_origin": "http://fixture.my.salesforce.com",
        },
        {"salesforce_connector_id": uuid4(), "salesforce_origin": ORIGIN + "/userinfo"},
        {"salesforce_connector_id": uuid4(), "salesforce_origin": ORIGIN + ":444"},
    ],
)
def test_config_rejects_partial_or_untrusted(config, updates):
    with pytest.raises(ValidationError):
        Config(
            _env_file=None,
            **{**config.model_dump(), "client_secret": config.client_secret, **updates},
        )


def test_config_optional_valid_and_duplicate(config, sf_config):
    assert config.salesforce_connector_id is None
    assert Config(
        _env_file=None, **{**sf_config.model_dump(), "client_secret": config.client_secret}
    )
    with pytest.raises(ValidationError):
        Config(
            _env_file=None,
            **{
                **sf_config.model_dump(),
                "client_secret": config.client_secret,
                "salesforce_connector_id": config.gmail_connector_id,
            },
        )
    assert permission("salesforce_connection_check") == ("salesforce", SALESFORCE_SCOPES)
    with pytest.raises(ValidationError):
        SalesforceCheck.model_validate({"url": "https://evil.example"})


async def test_connect_resume_exact_permissions_reuse_and_profile_not_shared(sf_config):
    identity, auth, provider, session, model, runner = setup(sf_config)
    await runner.start("Check my Salesforce connection")
    pending = runner.pending()
    assert pending["service"] == "salesforce" and set(pending["scopes"]) == SALESFORCE_SCOPES
    assert not provider.requests
    await connect(auth, identity, session, runner)
    assert runner.pending() is None
    assert "Salesforce connection verified" in str(runner.snapshot()["messages"][-1].content)
    assert PROFILE["organization_id"] in str(runner.snapshot()["messages"][-1].content)
    assert len(provider.requests) == 1 and not model.contexts
    assert "never-project-provider-fields" not in repr(runner.snapshot())
    assert "google-access-canary" not in repr(runner.snapshot())
    await runner.start("Check Salesforce again")
    assert runner.pending() is None and len(provider.requests) == 2
    assert sum(str(r.url).endswith("/access-token") for r in identity.requests) == 2
    await runner.reset("Recovered safely")
    await runner.start("Hi")
    assert PROFILE["preferred_username"] not in repr(model.contexts)
    await runner.start("List Salesforce contacts")
    assert "not supported" in str(runner.snapshot()["messages"][-1].content)
    assert len(provider.requests) == 2


async def test_unconfigured_never_falls_back_to_google(config):
    _, _, provider, _, _, runner = setup(config)
    with pytest.raises(FlowError, match="salesforce_unconfigured"):
        await runner.start("Check Salesforce")
    assert not provider.requests and runner.pending() is None


@pytest.mark.parametrize(
    "failure",
    ["denied", "wrong-subject", "missing-scope", "revoked", "expired", "expired-callback"],
)
async def test_authority_failure_never_dispatches(sf_config, failure):
    identity, auth, provider, session, _, runner = setup(sf_config)
    await runner.start("Check Salesforce")
    pending = runner.pending()
    op = pending["operation"]
    url = await auth.start(session, "salesforce", digest=op["digest"], scopes=SALESFORCE_SCOPES)
    query = parse_qs(url.split("?", 1)[1])
    assert query["connector_id"] == [str(sf_config.salesforce_connector_id)]
    state, code = identity.authorize(
        url, "another-customer" if failure == "wrong-subject" else "customer-one"
    )
    if failure == "expired-callback":
        session.pending_oauth.expires = time.time() - 1
    if failure in {"denied", "wrong-subject", "expired-callback"}:
        with pytest.raises(FlowError):
            await auth.callback(
                session, state, None if failure == "denied" else code, digest=op["digest"]
            )
        with pytest.raises(FlowError):
            await auth.callback(session, state, code, digest=op["digest"])
    else:
        if failure == "missing-scope":
            identity.broker_scopes = "openid"
        if failure == "missing-scope":
            with pytest.raises(FlowError, match="salesforce_connection_failed"):
                await connect(auth, identity, session, runner)
            assert runner.pending() is None
            assert not provider.requests
            return
        await connect(auth, identity, session, runner)
        if failure in {"revoked", "expired"}:
            provider.requests.clear()
            if failure == "revoked":
                identity.grants.clear()
            else:
                session.grants["salesforce"].tokens.expires = time.time() - 1
            await runner.start("Check Salesforce")
        assert runner.pending()["service"] == "salesforce"
    assert not provider.requests


@pytest.mark.parametrize(
    "failure", ["redirect", "forbidden", "timeout", "missing-org", "bad-id", "oversized", "control"]
)
async def test_provider_failures_safe_and_composer_recoverable(sf_config, failure):
    identity, auth, provider, session, _, runner = setup(sf_config)
    if failure == "redirect":
        provider.status = 302
    if failure == "forbidden":
        provider.status = 403
    if failure == "timeout":
        provider.timeout = True
    if failure == "missing-org":
        provider.response.pop("organization_id")
    if failure == "bad-id":
        provider.response["organization_id"] = "https://evil.example"
    if failure == "oversized":
        provider.response["name"] = "x" * 20000
    if failure == "control":
        provider.response["name"] = "bad\nname"
    await runner.start("Check Salesforce")
    with pytest.raises(FlowError, match="salesforce_unavailable"):
        await connect(auth, identity, session, runner)
    assert len(provider.requests) == 1 and runner.pending() is None
    assert "secret-upstream-canary" not in repr(runner.snapshot())
    await runner.start("Hi")
    assert runner.pending() is None


@pytest.mark.parametrize("use_model", [False, True])
async def test_native_salesforce_card_and_original_query_return(sf_config, use_model):
    identity, _, provider, _, model, _ = setup(sf_config)
    app = create_app(
        sf_config,
        transport=identity.transport,
        google_transport=provider.transport,
        model=model if use_model else None,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=sf_config.origin
    ) as client:
        page = await login(client, identity)
        response = await client.post(
            "/chat",
            data={"csrf": csrf(page), "text": "Check Salesforce"},
            headers={"Origin": sf_config.origin},
        )
        assert response.status_code == 303
        page = await client.get("/")
        assert "Connect Salesforce" in page.text and "No CRM records" in page.text
        import re

        fields = {
            name: re.search(f'name="{name}" value="([^"]+)"', page.text)[1]
            for name in ("csrf", "operation", "digest")
        }
        response = await client.post("/connect", data=fields, headers={"Origin": sf_config.origin})
        state, code = identity.authorize(response.headers["location"])
        response = await client.get("/callback?" + urlencode({"state": state, "code": code}))
        assert response.status_code == 303
        page = await client.get("/")
        assert (
            "Salesforce connection verified" in page.text
            and PROFILE["organization_id"] in page.text
        )
        assert (
            "never-project-provider-fields" not in page.text
            and "google-access-canary" not in page.text
        )
        assert len(provider.requests) == 1
