import base64
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from test_graph import EMAIL

from sales_genie.google import message_text
from sales_genie.tools import CalendarWindow, EmailProposal, GmailRead, GmailSearch


@pytest.mark.parametrize(
    "args",
    [
        {**EMAIL, "subject": "Header\r\nBcc: injected"},
        {**EMAIL, "to": ["Name <person@example.com>"]},
        {**EMAIL, "to": ["person@example.com"], "url": "https://evil.example.com"},
    ],
)
def test_invalid_email_payload(args):
    with pytest.raises(ValidationError):
        EmailProposal.model_validate(args)


def test_calendar_search_read_bounds():
    now = datetime.now(UTC)
    for start, end in [
        (now, now + timedelta(days=8)),
        (now + timedelta(days=32), now + timedelta(days=32, hours=1)),
        (now - timedelta(days=1), now),
    ]:
        with pytest.raises(ValidationError):
            CalendarWindow(start=start, end=end)
    with pytest.raises(ValidationError):
        GmailRead(message_id="../../profile")
    with pytest.raises(ValidationError):
        GmailSearch(query="sales", max_results=100)
    with pytest.raises(ValidationError):
        GmailSearch(query="sales", mailbox="other")


def test_html_attachments_and_bounded_text():
    data = base64.urlsafe_b64encode(
        b'<script>steal()</script><p>Hello</p><img src="https://evil.example.com">'
    ).decode()
    assert message_text({"mimeType": "text/html", "body": {"data": data}}) == "Hello"
    assert (
        message_text({"mimeType": "text/plain", "filename": "attachment", "body": {"data": data}})
        == ""
    )
    assert (
        message_text({"mimeType": "text/plain", "body": {"attachmentId": "secret", "data": data}})
        == ""
    )
    text = base64.urlsafe_b64encode(b"a" * 10000).decode()
    assert len(message_text({"mimeType": "text/plain", "body": {"data": text}})) == 4000
