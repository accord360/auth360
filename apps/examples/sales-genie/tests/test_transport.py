import httpx
import pytest

from sales_genie.errors import FlowError, message
from sales_genie.transport import JsonTransport


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(302, headers={"location": "https://attacker.example.com"}),
        httpx.Response(500, json={"error": "private-upstream-canary"}),
        httpx.Response(200, content=b"x" * 65537),
        httpx.Response(200, json=["not-an-object"]),
        httpx.Response(200, content=b"invalid-json-canary"),
    ],
)
async def test_bounded_safe_upstream_errors(response):
    requests = []

    def handle(request):
        requests.append(request)
        return response

    transport = JsonTransport(httpx.AsyncClient(transport=httpx.MockTransport(handle)))
    with pytest.raises(FlowError) as error:
        await transport.request("GET", "https://trusted.example.com")
    assert len(requests) == 1
    assert "canary" not in str(error.value) + message(error.value)


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("accessNotConfigured", "google_api_disabled"),
        ("SERVICE_DISABLED", "google_api_disabled"),
        ("insufficientPermissions", "google_scope_required"),
        ("ACCESS_TOKEN_SCOPE_INSUFFICIENT", "google_scope_required"),
        ("userRateLimitExceeded", "google_rate_limited"),
        ("domainPolicy", "google_domain_policy"),
        ("private-unknown-canary", "google_forbidden"),
    ],
)
async def test_google_errors_keep_only_fixed_safe_categories(reason, expected):
    response = httpx.Response(
        403,
        json={
            "error": {
                "message": "private-email-and-token-canary",
                "errors": [{"reason": reason}],
                "details": [{"reason": reason, "metadata": {"secret": "private-canary"}}],
            }
        },
    )
    transport = JsonTransport(httpx.AsyncClient(transport=httpx.MockTransport(lambda _: response)))
    with pytest.raises(FlowError) as error:
        await transport.request("GET", "https://gmail.googleapis.com/gmail/v1/users/me/messages")
    assert error.value.code == expected
    assert "canary" not in str(error.value) + message(error.value)


@pytest.mark.parametrize(
    "status,upstream,expected",
    [
        (409, "provider_reconnect_required", "broker_reconnect_required"),
        (409, "private-canary", "provider_unavailable"),
        (403, "provider_reconnect_required", "provider_unavailable"),
    ],
)
async def test_broker_conflict_mapping_is_explicit_and_redacted(status, upstream, expected):
    transport = JsonTransport(
        httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    status, json={"error": upstream, "detail": "private-canary"}
                )
            )
        )
    )
    with pytest.raises(FlowError) as result:
        await transport.request(
            "POST",
            "https://auth.example.test/access-token",
            conflict_codes={"provider_reconnect_required": "broker_reconnect_required"},
        )
    assert result.value.code == expected and result.value.status == status
    assert "private-canary" not in str(result.value)
