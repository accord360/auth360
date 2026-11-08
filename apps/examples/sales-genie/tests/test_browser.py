"""Real Chromium/native-form journey; all remote services are controlled fixtures."""

import asyncio
import socket
from urllib.parse import urlencode

import pytest
import uvicorn
from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from playwright.async_api import async_playwright
from test_graph import EMAIL, GoogleFixture, ScriptedModel, call

from sales_genie.web import create_app


@pytest.mark.parametrize("trust_hosted_ui", [False, True])
async def test_native_browser_flow(config, identity, trust_hosted_ui):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    auth_sock = socket.socket()
    auth_sock.bind(("127.0.0.1", 0))
    auth_origin = f"http://localhost:{auth_sock.getsockname()[1]}"
    hosted_sock = socket.socket()
    hosted_sock.bind(("127.0.0.1", 0))
    hosted_origin = f"http://localhost:{hosted_sock.getsockname()[1]}"
    origin = f"http://localhost:{port}"
    config = config.model_copy(
        update={
            "public_origin": origin,
            "issuer": auth_origin + "/directories/" + str(config.directory),
            "api_url": auth_origin,
            "auth_ui_origin": hosted_origin if trust_hosted_ui else auth_origin,
        }
    )
    identity.config = config
    google = GoogleFixture()
    app = create_app(
        config,
        transport=identity.transport,
        google_transport=google.transport,
        model=ScriptedModel([call("unknown_tool", {}), call("gmail_draft", EMAIL)]),
    )

    @app.get("/directories/{directory}/oauth/authorize")
    async def fixture_authorize(request: Request):
        if request.query_params.get("connector_id"):
            assert request.query_params.get("prompt") == "login"
        return RedirectResponse(hosted_origin + "/hosted/consent?" + request.url.query, 303)

    @app.get("/hosted/consent")
    async def fixture_consent(request: Request):
        state, code = identity.authorize(str(request.url))
        callback = config.callback + "?" + urlencode({"state": state, "code": code})
        return HTMLResponse(
            "<h1>Fixture Auth360 consent</h1>"
            f'<a href="{callback.replace("&", "&amp;")}">'
            "Approve fixture consent</a>"
        )

    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False))
    running = asyncio.create_task(server.serve(sockets=[sock, auth_sock, hosted_sock]))
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.02)
        assert server.started
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch()
            page = await browser.new_page()
            page.set_default_timeout(5000)

            await page.goto(origin)
            if not trust_hosted_ui:
                async with page.expect_event(
                    "console", predicate=lambda message: "form-action" in message.text
                ):
                    await page.get_by_role("button", name="Sign in with Auth360").click()
                assert await page.get_by_role("link", name="Approve fixture consent").count() == 0
                await browser.close()
                return
            await page.get_by_role("button", name="Sign in with Auth360").click()
            await page.get_by_role("link", name="Approve fixture consent").click()
            await page.get_by_label("Message", exact=True).fill("Summarize my unread email")
            await page.get_by_role("button", name="Ask Sales Genie").click()
            await page.get_by_text("Request stopped. You can send a new message.").wait_for()
            assert await page.get_by_role("button", name="Cancel pending request").count() == 0
            await page.get_by_label("Message", exact=True).fill(
                "Create this exact demo email draft"
            )
            await page.get_by_role("button", name="Ask Sales Genie").click()
            await page.get_by_role("button", name="Connect Gmail").click()
            await page.get_by_role("link", name="Approve fixture consent").click()
            await page.get_by_role("button", name="Confirm draft creation").wait_for()
            assert await page.get_by_text("sender@example.com", exact=True).count() == 1
            assert not google.writes
            assert "google-access-canary" not in await page.content()
            await page.get_by_role("button", name="Confirm draft creation").click()
            await page.get_by_text("Gmail draft created.", exact=True).wait_for()
            assert len(google.writes) == 1
            # Native controls remain usable with JavaScript disabled (no scripts shipped).
            await page.get_by_role("button", name="Sign out", exact=True).click()
            await page.get_by_role("button", name="Sign in with Auth360").wait_for()
            await browser.close()
    finally:
        server.should_exit = True
        await running
        sock.close()
        auth_sock.close()
        hosted_sock.close()


async def test_google_consent_returns_to_original_unicode_summary_without_extra_submit(
    config, identity
):
    import base64
    import secrets
    from html import escape

    import httpx
    from langchain_core.messages import AIMessage

    from sales_genie.transport import JsonTransport

    sockets = []
    for _ in range(4):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)
    origin, issuer_origin, hosted_origin, google_origin = [
        f"http://localhost:{sock.getsockname()[1]}" for sock in sockets
    ]
    config = config.model_copy(
        update={
            "public_origin": origin,
            "issuer": issuer_origin + "/directories/" + str(config.directory),
            "api_url": issuer_origin,
            "auth_ui_origin": hosted_origin,
        }
    )
    identity.config = config
    requests = []

    def provider(request):
        requests.append(request)
        assert request.headers["authorization"] == "Bearer google-access-canary"
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "abc123"}]})
        return httpx.Response(
            200,
            json={
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [{"name": "Subject", "value": "Multilingual fixture"}],
                    "body": {"data": base64.urlsafe_b64encode(("你好🙂" * 1400).encode()).decode()},
                }
            },
        )

    model = ScriptedModel(
        [
            call("gmail_search", {"query": "is:unread"}),
            call("gmail_read", {"message_id": "abc123"}),
            AIMessage("Summary of the selected multilingual unread email."),
        ]
    )
    app = create_app(
        config,
        transport=identity.transport,
        model=model,
        google_transport=JsonTransport(httpx.AsyncClient(transport=httpx.MockTransport(provider))),
    )
    flows = {}
    callbacks = []

    def approval(query):
        state, code = identity.authorize(config.issuer + "/oauth/authorize?" + query)
        callback = config.callback + "?" + urlencode({"state": state, "code": code})
        callbacks.append(callback)
        return HTMLResponse(
            '<h1>Auth360 application consent</h1><a href="'
            + escape(callback, quote=True)
            + '">Approve fixture consent</a>'
        )

    @app.get("/directories/{directory}/oauth/authorize")
    async def authorize(request: Request):
        return RedirectResponse(hosted_origin + "/fixture/consent?" + request.url.query, 303)

    @app.get("/fixture/consent")
    async def hosted(request: Request):
        if not request.query_params.get("connector_id"):
            return approval(request.url.query)
        assert request.query_params.get("prompt") == "login"
        state = secrets.token_urlsafe(24)
        flows[state] = request.url.query
        return HTMLResponse(
            '<h1>Auth360 Connect Gmail</h1><a href="'
            + google_origin
            + "/fixture/google?state="
            + state
            + '">Connect fixture Google</a>'
        )

    @app.get("/fixture/google")
    async def google(request: Request):
        state = request.query_params["state"]
        assert state in flows
        return HTMLResponse(
            '<h1>Google Gmail consent</h1><a href="'
            + hosted_origin
            + "/fixture/google-callback?state="
            + state
            + '">Approve fixture Google</a>'
        )

    @app.get("/fixture/google-callback")
    async def returned(request: Request):
        return approval(flows.pop(request.query_params["state"]))

    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False))
    task = asyncio.create_task(server.serve(sockets=sockets))
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.02)
        assert server.started
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch()
            context = await browser.new_context(java_script_enabled=False)
            page = await context.new_page()
            page.set_default_timeout(5000)
            await page.goto(origin)
            await page.get_by_role("button", name="Sign in with Auth360").click()
            await page.get_by_role("link", name="Approve fixture consent").click()
            await page.get_by_label("Message", exact=True).fill("Summarize my unread email")
            await page.get_by_role("button", name="Ask Sales Genie").click()
            await page.get_by_text("By choosing Connect Gmail, you approve", exact=False).wait_for()
            await page.get_by_role("button", name="Connect Gmail", exact=True).click()
            assert not requests
            await page.get_by_role("link", name="Connect fixture Google").click()
            await page.get_by_role("heading", name="Google Gmail consent").wait_for()
            await page.get_by_role("link", name="Approve fixture Google").click()
            await page.get_by_role("heading", name="Auth360 application consent").wait_for()
            assert not requests
            await page.get_by_role("link", name="Approve fixture consent").click()
            await page.get_by_text(
                "Summary of the selected multilingual unread email.", exact=True
            ).wait_for()
            assert page.url == origin + "/"
            assert len(requests) == 2
            assert "你好🙂" in str(model.contexts[-1])
            assert (
                await page.get_by_role(
                    "button", name="Allow email reading for this request"
                ).count()
                == 0
            )
            assert await page.get_by_role("button", name="Connect Gmail", exact=True).count() == 0
            assert "google-access-canary" not in await page.content()
            # The verified return is one-use: revisiting it cannot re-read mail.
            await page.goto(callbacks[-1])
            assert len(requests) == 2
            await browser.close()
    finally:
        server.should_exit = True
        await task
        for sock in sockets:
            sock.close()
