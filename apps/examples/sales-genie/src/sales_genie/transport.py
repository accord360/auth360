"""Bounded transport with fixed safe failures and no implicit retries or redirects."""

import json
from typing import Any
from urllib.parse import urlsplit

import httpx

from .errors import FlowError


def google_failure(url: str, status: int, data: bytes | bytearray) -> str:
    """Keep only fixed error categories, never upstream messages, IDs or credentials."""
    endpoint = urlsplit(url)
    if endpoint.hostname not in {"gmail.googleapis.com", "www.googleapis.com"}:
        return "provider_unavailable"
    if status == 401:
        return "google_auth_required"
    if status == 429:
        return "google_rate_limited"
    if status != 403:
        return "provider_unavailable"
    try:
        parsed = json.loads(data)
        error = parsed.get("error", {}) if isinstance(parsed, dict) else {}
        if not isinstance(error, dict):
            return "google_forbidden"
        reasons = {
            item.get("reason")
            for key in ("errors", "details")
            for item in error.get(key, [])
            if isinstance(item, dict) and isinstance(item.get("reason"), str)
        }
    except (ValueError, TypeError):
        reasons = set()
    if reasons & {"accessNotConfigured", "SERVICE_DISABLED", "API_DISABLED"}:
        return "google_api_disabled"
    if reasons & {"insufficientPermissions", "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}:
        return "google_scope_required"
    if reasons & {
        "rateLimitExceeded",
        "userRateLimitExceeded",
        "dailyLimitExceeded",
        "RATE_LIMIT_EXCEEDED",
    }:
        return "google_rate_limited"
    if "domainPolicy" in reasons:
        return "google_domain_policy"
    return "google_forbidden"


class JsonTransport:
    def __init__(self, client: httpx.AsyncClient | None = None):
        self.client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(20, connect=5), follow_redirects=False, trust_env=False
        )

    async def request(
        self,
        method: str,
        url: str,
        *,
        limit: int = 65536,
        conflict_codes: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        try:
            async with self.client.stream(method, url, **kwargs) as response:
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > limit:
                        raise FlowError("provider_unavailable", 502)
                if response.status_code not in range(200, 300):
                    code = google_failure(url, response.status_code, data)
                    if response.status_code == 409 and conflict_codes:
                        try:
                            payload = json.loads(data)
                            upstream = payload.get("error") if isinstance(payload, dict) else None
                            if isinstance(upstream, str):
                                code = conflict_codes.get(upstream, code)
                        except ValueError:
                            pass
                    raise FlowError(code, response.status_code)
                parsed = json.loads(data) if data else {}
                if not isinstance(parsed, dict):
                    raise FlowError("provider_unavailable", 502)
                return parsed
        except (httpx.HTTPError, ValueError, TypeError):
            raise FlowError("provider_unavailable", 502) from None

    async def close(self) -> None:
        await self.client.aclose()
