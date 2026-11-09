import re
from urllib.parse import urlencode

import httpx
import pytest
from langchain_core.messages import AIMessage
from test_graph import EMAIL, GoogleFixture, ScriptedModel, call

from sales_genie.transport import JsonTransport
from sales_genie.web import create_app


def csrf(response):
    return re.search(r'name="csrf" value="([^"]+)"', response.text)[1]


async def test_signup_links_to_auth360_without_local_password_form(config, identity):
    signup_url = f"http://localhost:3000/identity-directories/{config.directory}/signup"
    config = config.model_copy(update={"signup_url": signup_url})
    app = create_app(config, transport=identity.transport)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await client.get("/")
        assert f'href="{signup_url}">Sign up</a>' in page.text
        assert 'type="password"' not in page.text
        assert "private-client-canary" not in page.text


async def login(client, identity):
    response = await client.get("/")
    old_cookie = client.cookies.get("sales-genie-local")
    response = await client.post(
        "/login", data={"csrf": csrf(response)}, headers={"Origin": "http://localhost:3022"}
    )
    state, code = identity.authorize(response.headers["location"])
    response = await client.get("/callback?" + urlencode({"state": state, "code": code}))
    assert response.status_code == 303
    assert client.cookies.get("sales-genie-local") != old_cookie
    return await client.get("/")


async def test_browser_login_chat_connect_review_confirm_logout(config, identity):
    google = GoogleFixture()
    app = create_app(
        config,
        transport=identity.transport,
        google_transport=google.transport,
        model=ScriptedModel([call("gmail_send", EMAIL)]),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        token = csrf(page)
        headers = {"Origin": config.origin}
        response = await client.post(
            "/chat",
            data={"csrf": token, "text": "Send this email", "mode": "send"},
            headers=headers,
        )
        assert response.status_code == 303
        page = await client.get("/")
        assert "Connect Gmail" in page.text
        session = app.state.sessions.find(client.cookies.get("sales-genie-local"))
        pending = session.runner.pending()["operation"]
        response = await client.post(
            "/connect",
            data={"csrf": token, "operation": pending["id"], "digest": pending["digest"]},
            headers=headers,
        )
        state, code = identity.authorize(response.headers["location"])
        response = await client.get("/callback?" + urlencode({"state": state, "code": code}))
        assert response.status_code == 303
        page = await client.get("/")
        assert "Confirm send" in page.text and "sender@example.com" in page.text
        assert not google.writes
        pending = session.runner.pending()["operation"]
        body = {"csrf": token, "operation": pending["id"], "digest": pending["digest"]}
        edited = await client.post(
            "/confirm", data={**body, "to": "attacker@example.com"}, headers=headers
        )
        assert edited.status_code == 400 and not google.writes
        await client.post("/confirm", data=body, headers=headers)
        assert len(google.writes) == 1
        await client.post("/confirm", data=body, headers=headers)
        assert len(google.writes) == 1
        page = await client.get("/")
        for secret in ("google-access-canary", "local-refresh-canary", "private-client-canary"):
            assert secret not in page.text
        await client.post("/logout", data={"csrf": token}, headers=headers)
        assert not session.active and not session.grants
        assert identity.revoked
        assert (
            await client.post("/chat", data={"csrf": token}, headers=headers)
        ).status_code == 401


async def test_origin_csrf_duplicate_fields_isolation_and_security_headers(config, identity):
    app = create_app(
        config, transport=identity.transport, model=ScriptedModel([AIMessage("Hello")])
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        token = csrf(page)
        for fields, origin in [
            ({"csrf": token}, "https://evil.example.com"),
            ({"csrf": "wrong"}, config.origin),
        ]:
            response = await client.post("/logout", data=fields, headers={"Origin": origin})
            assert response.status_code == 403
        response = await client.post(
            "/logout",
            content=urlencode({"csrf": token}) + "&csrf=duplicate",
            headers={"Origin": config.origin, "Content-Type": "application/x-www-form-urlencoded"},
        )
        assert response.status_code == 400
        response = await client.post(
            "/chat",
            content="x" * 32769,
            headers={"Origin": config.origin, "Content-Type": "application/x-www-form-urlencoded"},
        )
        assert response.status_code == 413
        await client.post(
            "/chat",
            data={"csrf": token, "text": "Hi", "mode": "chat"},
            headers={"Origin": config.origin},
        )
        page = await client.get("/")
        assert "Hello" in page.text
        assert page.headers["cache-control"] == "no-store"
        assert "script-src 'none'" in page.headers["content-security-policy"]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=config.origin
        ) as stranger:
            other = await stranger.get("/")
            assert "Hello" not in other.text and "Sign in with Auth360" in other.text
        session = app.state.sessions.find(client.cookies.get("sales-genie-local"))
        session.expires = 0
        assert (
            await client.post("/logout", data={"csrf": token}, headers={"Origin": config.origin})
        ).status_code == 401


async def test_missing_gemini_readiness(config, identity):
    app = create_app(config, transport=identity.transport)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        assert (await client.get("/health/live")).status_code == 200
        assert (await client.get("/health/ready")).status_code == 503
        assert "unconfigured" in (await client.get("/")).text


async def test_restart_uncertainty_is_visible_before_first_model_call(config, identity):
    import time

    from sales_genie.journal import Journal, fingerprint

    journal = Journal(config.journal_path)
    owner = fingerprint([config.issuer, "customer-one"])
    binding = {"owner": owner, "session": "old-session-hash", "conversation": "old-conversation"}
    journal.review(
        "uncertain-operation",
        **binding,
        kind="send",
        digest="opaque-payload-hash",
        expires=time.time() + 60,
    )
    journal.approve("uncertain-operation", **binding, digest="opaque-payload-hash")
    journal.admit("uncertain-operation", **binding, digest="opaque-payload-hash")
    app = create_app(config, transport=identity.transport)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        assert "Uncertain send" in page.text
        assert "Confirm send" not in page.text
        assert app.state.sessions.find(client.cookies.get("sales-genie-local")).runner is None
        response = await client.post(
            "/acknowledge",
            data={"csrf": csrf(page), "operation": "uncertain-operation", "inspected": "yes"},
            headers={"Origin": config.origin},
        )
        assert response.status_code == 303
        assert not journal.unknown(owner)


async def test_chat_defaults_to_query_driven_connect_and_inline_sharing(config, identity):
    google = GoogleFixture()
    app = create_app(
        config,
        transport=identity.transport,
        google_transport=google.transport,
        model=ScriptedModel([call("gmail_search", {"query": "sales"}), AIMessage("Found one.")]),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        assert "Task permissions" not in page.text
        assert "Auth360 · Customer Identity" not in page.text
        response = await client.post(
            "/chat",
            data={"csrf": csrf(page), "text": "Find my sales emails"},
            headers={"Origin": config.origin},
        )
        assert response.status_code == 303
        page = await client.get("/")
        assert "Connect Gmail" in page.text
        session = app.state.sessions.find(client.cookies.get("sales-genie-local"))
        op = session.runner.pending()["operation"]
        response = await client.post(
            "/connect",
            data={"csrf": csrf(page), "operation": op["id"], "digest": op["digest"]},
            headers={"Origin": config.origin},
        )
        state, code = identity.authorize(response.headers["location"])
        await client.get("/callback?" + urlencode({"state": state, "code": code}))
        page = await client.get("/")
        assert "Allow email reading for this request" not in page.text
        assert session.pending_oauth is None
        assert len(google.requests) == 1
        assert "Found one." in (await client.get("/")).text


async def test_failed_model_request_keeps_composer_and_accepts_next_message(config, identity):
    app = create_app(
        config,
        transport=identity.transport,
        model=ScriptedModel([call("unknown_tool", {}), AIMessage("Hello again")]),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        token = csrf(page)
        await client.post(
            "/chat",
            data={"csrf": token, "text": "Summarize unread mail"},
            headers={"Origin": config.origin},
        )
        page = await client.get("/")
        assert 'name="text"' in page.text
        assert "Cancel pending request" not in page.text
        await client.post(
            "/chat", data={"csrf": token, "text": "Hello"}, headers={"Origin": config.origin}
        )
        assert "Hello again" in (await client.get("/")).text


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("accessNotConfigured", "API is disabled"),
        ("domainPolicy", "Workspace policy blocks"),
        ("userRateLimitExceeded", "temporarily limited"),
        ("insufficientPermissions", "connection completed, but Google still rejected"),
    ],
)
async def test_google_failure_after_consent_never_repeats_connect(
    config, identity, reason, expected
):
    google = JsonTransport(
        httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(403, json={"error": {"errors": [{"reason": reason}]}})
            )
        )
    )
    app = create_app(
        config,
        transport=identity.transport,
        google_transport=google,
        model=ScriptedModel([call("gmail_search", {"query": "is:unread"})]),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        headers = {"Origin": config.origin}
        await client.post(
            "/chat", data={"csrf": csrf(page), "text": "Summarize unread email"}, headers=headers
        )
        session = app.state.sessions.find(client.cookies.get("sales-genie-local"))
        op = session.runner.pending()["operation"]
        response = await client.post(
            "/connect",
            data={"csrf": session.csrf, "operation": op["id"], "digest": op["digest"]},
            headers=headers,
        )
        state, code = identity.authorize(response.headers["location"])
        await client.get("/callback?" + urlencode({"state": state, "code": code}))
        page = await client.get("/")
        assert expected in page.text
        assert "Connect Gmail" not in page.text
        assert 'name="text"' in page.text
        assert session.runner.pending() is None
        assert ("gmail" in session.grants) == (reason != "insufficientPermissions")


async def test_connection_callback_resumes_original_summary_without_new_chat_message(
    config, identity
):
    import base64

    requests = []

    def handle(request):
        requests.append(request)
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "abc123"}]})
        return httpx.Response(
            200,
            json={
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [{"name": "Subject", "value": "Meeting request"}],
                    "body": {"data": base64.urlsafe_b64encode(b"Please meet Tuesday.").decode()},
                }
            },
        )

    model = ScriptedModel(
        [
            call("gmail_search", {"query": "is:unread"}),
            call("gmail_read", {"message_id": "abc123"}),
            AIMessage("One selected unread email asks to meet Tuesday."),
        ]
    )
    app = create_app(
        config,
        transport=identity.transport,
        model=model,
        google_transport=JsonTransport(httpx.AsyncClient(transport=httpx.MockTransport(handle))),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        headers = {"Origin": config.origin}
        await client.post(
            "/chat", data={"csrf": csrf(page), "text": "Summarize unread email"}, headers=headers
        )
        session = app.state.sessions.find(client.cookies.get("sales-genie-local"))
        op = session.runner.pending()["operation"]
        response = await client.post(
            "/connect",
            data={"csrf": session.csrf, "operation": op["id"], "digest": op["digest"]},
            headers=headers,
        )
        state, code = identity.authorize(response.headers["location"])
        await client.get("/callback?" + urlencode({"state": state, "code": code}))
        page = await client.get("/")
        assert "Allow email reading for this request" not in page.text
        assert "asks to meet Tuesday" in page.text
        assert "Please meet Tuesday" in str(model.contexts[-1])
        assert len(requests) == 2
        assert "Connect Gmail" not in page.text
        assert session.runner.pending() is None
        assert len([m for m in session.runner.snapshot()["messages"] if m.type == "human"]) == 1


async def test_native_callback_requests_provider_renewal_then_answers_original_query(
    config, identity
):
    deliveries = []

    def handle(request):
        if request.url.path.endswith("/access-token"):
            deliveries.append(request)
            if len(deliveries) == 1:
                return httpx.Response(409, json={"error": "provider_reconnect_required"})
        return identity.handle(request)

    identity.transport = JsonTransport(httpx.AsyncClient(transport=httpx.MockTransport(handle)))
    google = GoogleFixture()
    app = create_app(
        config,
        transport=identity.transport,
        google_transport=google.transport,
        model=ScriptedModel(
            [call("gmail_search", {"query": "is:unread"}), AIMessage("Unread result retrieved.")]
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=config.origin
    ) as client:
        page = await login(client, identity)
        query = "Summarize my unread emails"
        await client.post(
            "/chat", data={"csrf": csrf(page), "text": query}, headers={"Origin": config.origin}
        )
        session = app.state.sessions.find(client.cookies.get("sales-genie-local"))
        frozen = dict(session.runner.pending()["operation"])
        for attempt in range(2):
            page = await client.get("/")
            if attempt:
                assert "Renew Gmail" in page.text
                assert "no uncertain refresh token is retried" in page.text
                assert "Google still rejected" not in page.text
                assert not google.requests
            response = await client.post(
                "/connect",
                data={"csrf": csrf(page), "operation": frozen["id"], "digest": frozen["digest"]},
                headers={"Origin": config.origin},
            )
            state, code = identity.authorize(response.headers["location"])
            callback = "/callback?" + urlencode({"state": state, "code": code})
            await client.get(callback)
        page = await client.get("/")
        assert "Unread result retrieved." in page.text and query in page.text
        assert len(google.requests) == 1 and len(deliveries) == 2
        assert session.runner.pending() is None
        await client.get(callback)
        assert len(google.requests) == 1
