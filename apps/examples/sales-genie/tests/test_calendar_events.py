from datetime import UTC, datetime

import httpx
import pytest
from langchain_core.messages import AIMessage
from pydantic import ValidationError
from test_graph import call, connect, setup

from sales_genie.errors import FlowError
from sales_genie.oauth import CALENDAR_READ, OPENID
from sales_genie.tools import CalendarEvents, permission
from sales_genie.transport import JsonTransport


def window(**kwargs):
    return CalendarEvents(
        start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2027, 1, 1, tzinfo=UTC), **kwargs
    )


def test_annual_event_bounds_and_readonly_permission():
    assert window().start.year == 2026
    assert permission("calendar_events") == ("calendar", frozenset({OPENID, CALENDAR_READ}))
    for extra in ({"calendar": "https://evil.example"}, {"max_results": 51}, {"query": "\n"}):
        with pytest.raises(ValidationError):
            window(**extra)
    for end in ("2028-01-01T00:00:00Z", "2025-01-01T00:00:00Z", "2027-01-01"):
        with pytest.raises(ValidationError):
            CalendarEvents(start="2026-01-01T00:00:00Z", end=end)


async def test_holiday_connect_resumes_calendar_not_gmail(config, identity):
    args = window(calendar="holidays").model_dump(mode="json")
    session, auth, google, model, journal, runner = setup(
        config,
        identity,
        [call("calendar_events", args), AIMessage("Found New Year on January 1, 2026.")],
    )
    paths = []

    def provider(request):
        assert request.method == "GET"
        assert request.url.host == "www.googleapis.com"
        assert request.headers["authorization"] == "Bearer google-access-canary"
        paths.append(request.url.path)
        if request.url.path.endswith("/calendarList"):
            return httpx.Response(
                200,
                json={
                    "items": [
                        {"id": "private-mailbox", "summary": "Personal"},
                        {
                            "id": "en.indian#holiday@group.v.calendar.google.com",
                            "summary": "Holidays in India",
                        },
                    ]
                },
            )
        assert request.url.params["timeMin"].startswith("2026-01-01")
        assert request.url.params["timeMax"].startswith("2027-01-01")
        assert request.url.params["singleEvents"] == "true"
        assert not request.url.params.get("q")
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "summary": "New Year",
                        "start": {"date": "2026-01-01"},
                        "end": {"date": "2026-01-02"},
                        "description": "private-description-canary",
                        "attendees": [{"email": "private@example.com"}],
                    }
                ]
            },
        )

    runner.google.transport = JsonTransport(
        httpx.AsyncClient(transport=httpx.MockTransport(provider))
    )
    await runner.start("Holidays in my calendar for 2026")
    assert runner.pending()["service"] == "calendar"
    assert CALENDAR_READ in runner.pending()["scopes"]
    assert not google.requests and not paths
    await connect(auth, identity, session, runner)
    assert runner.pending() is None and len(paths) == 2
    context = str(model.contexts[-1])
    assert "New Year" in context and "2026-01-02" in context
    assert "private-description-canary" not in context and "private@example.com" not in context
    assert "private-mailbox" not in context and "holiday@" not in context
    assert len([r for r in identity.requests if r.url.path.endswith("/access-token")]) == 2


@pytest.mark.parametrize("count,paged", [(0, False), (4, False), (1, True)])
async def test_missing_and_partial_holiday_calendars(config, identity, count, paged):
    session, auth, google, model, journal, runner = setup(
        config,
        identity,
        [
            call("calendar_events", window(calendar="holidays").model_dump(mode="json")),
            AIMessage("A bounded calendar result."),
        ],
    )
    reads = []

    def provider(request):
        reads.append(request.url.path)
        if request.url.path.endswith("/calendarList"):
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": f"{i}#holiday@group.v.calendar.google.com",
                            "summary": f"Holiday {i}",
                        }
                        for i in range(count)
                    ],
                    **({"nextPageToken": "private-pagination-canary"} if paged else {}),
                },
            )
        return httpx.Response(200, json={"items": []})

    runner.google.transport = JsonTransport(
        httpx.AsyncClient(transport=httpx.MockTransport(provider))
    )
    await runner.start("My calendar holidays")
    await connect(auth, identity, session, runner)
    assert len(reads) == 1 + min(count, 3)
    context = str(model.contexts[-1])
    assert ('"truncated": true' in context) == (count > 3 or paged)
    assert "private-pagination-canary" not in context
    if count == 0:
        assert '"calendars": []' in context


async def test_event_scope_denial_preserves_unrelated_grants(config, identity):
    session, auth, google, model, journal, runner = setup(
        config, identity, [call("calendar_events", window().model_dump(mode="json"))]
    )
    runner.google.transport = JsonTransport(
        httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    403, json={"error": {"errors": [{"reason": "insufficientPermissions"}]}}
                )
            )
        )
    )
    await runner.start("My calendar events in 2026")
    with pytest.raises(FlowError, match="google_connection_failed"):
        await connect(auth, identity, session, runner)
    assert "calendar" not in session.grants


async def test_freebusy_grant_does_not_authorize_event_read(config, identity):
    from sales_genie.oauth import CALENDAR
    from sales_genie.sessions import Grant

    session, auth, google, model, journal, runner = setup(
        config, identity, [call("calendar_events", window().model_dump(mode="json"))]
    )
    old_scopes = frozenset({OPENID, CALENDAR})
    state, code = identity.authorize(await auth.start(session, "calendar", scopes=old_scopes))
    _, _, tokens = await auth.callback(session, state, code)
    session.grants["calendar"] = Grant(tokens, old_scopes)
    await runner.start("Read my calendar events in 2026")
    assert runner.pending()["service"] == "calendar"
    assert set(runner.pending()["scopes"]) == {OPENID, CALENDAR_READ}
    assert not google.requests
    assert not any(r.url.path.endswith("/access-token") for r in identity.requests)


async def test_primary_event_result_budget_and_partial_response(config, identity):
    import json

    session, auth, google, model, journal, runner = setup(
        config,
        identity,
        [call("calendar_events", window().model_dump(mode="json")), AIMessage("Partial events.")],
    )

    def provider(request):
        assert request.url.path.endswith("/calendars/primary/events")
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "summary": "a" * 1000,
                        "start": {"dateTime": "2026-03-01T12:00:00+05:30"},
                        "end": {"dateTime": "2026-03-01T13:00:00+05:30"},
                    }
                    for _ in range(50)
                ],
                "nextPageToken": "never-echo-this-token",
            },
        )

    runner.google.transport = JsonTransport(
        httpx.AsyncClient(transport=httpx.MockTransport(provider))
    )
    await runner.start("Read my calendar events in 2026")
    await connect(auth, identity, session, runner)
    result = json.loads(model.contexts[-1][-1].content)
    assert result["truncated"] and 0 < len(result["events"]) < 50
    assert len(json.dumps(result, ensure_ascii=False)) <= 9000
    assert result["events"][0]["start"]["dateTime"].endswith("+05:30")
    assert "never-echo-this-token" not in str(model.contexts[-1])
