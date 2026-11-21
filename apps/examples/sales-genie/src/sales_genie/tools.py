"""Validated application-owned tool schemas; mailbox identity and endpoints are never arguments."""

from datetime import UTC, datetime
from typing import Literal

from email_validator import EmailNotValidError, validate_email
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from .oauth import CALENDAR, CALENDAR_READ, GMAIL_COMPOSE, GMAIL_READ, OPENID, SALESFORCE_SCOPES
from .sessions import Service

Mode = Literal["auto", "chat", "calendar", "gmail", "draft", "send", "salesforce"]


class ToolInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CalendarWindow(ToolInput):
    """Check only primary-calendar free/busy within a future bounded UTC window."""

    start: AwareDatetime = Field(description="Future RFC3339 start including timezone")
    end: AwareDatetime = Field(
        description="RFC3339 end; at most seven days later and within the next 31 days"
    )

    @model_validator(mode="after")
    def bounded_window(self) -> "CalendarWindow":
        now = datetime.now(UTC)
        if (
            self.start < now
            or self.end <= self.start
            or (self.end - self.start).total_seconds() > 7 * 86400
            or (self.end - now).total_seconds() > 31 * 86400
        ):
            raise ValueError("Choose a future window of at most seven days within 31 days")
        return self


class SalesforceCheck(ToolInput):
    """Confirm only the connected Salesforce account and organization; no CRM records or writes."""


class CalendarEvents(ToolInput):
    """List events in primary or subscribed holiday calendars; use holidays for annual holidays.

    Preserve the requested year, including past dates. No Gmail search is needed.
    """

    start: AwareDatetime
    end: AwareDatetime
    calendar: Literal["primary", "holidays"] = "primary"
    query: str = Field(default="", max_length=256)
    max_results: int = Field(default=50, ge=1, le=50, strict=True)

    @model_validator(mode="after")
    def bounded_window(self) -> "CalendarEvents":
        if not 0 < (self.end - self.start).total_seconds() <= 366 * 86400:
            raise ValueError("Choose a window of at most 366 days")
        if any(ord(char) < 32 for char in self.query):
            raise ValueError("Use a text query")
        return self


class GmailSearch(ToolInput):
    """Search bounded Gmail message IDs; no attachments or external requests."""

    query: str = Field(min_length=1, max_length=512)
    max_results: int = Field(default=5, ge=1, le=5, strict=True)

    @field_validator("query")
    @classmethod
    def no_control(cls, value: str) -> str:
        if any(ord(char) < 32 for char in value):
            raise ValueError("Use a text query")
        return value


class GmailRead(ToolInput):
    """Read one selected message as bounded plain text, excluding attachments."""

    message_id: str = Field(pattern=r"^[a-fA-F0-9]{1,128}$")


class EmailProposal(ToolInput):
    """Propose an email for customer review; this schema cannot itself authorize a write."""

    to: list[str] = Field(min_length=1, max_length=10)
    cc: list[str] = Field(default_factory=list, max_length=10)
    bcc: list[str] = Field(default_factory=list, max_length=10)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=10000, description="Plain text only")

    @field_validator("to", "cc", "bcc")
    @classmethod
    def valid_addresses(cls, values: list[str]) -> list[str]:
        try:
            return [
                validate_email(value, check_deliverability=False, allow_smtputf8=False).ascii_email
                or value
                for value in values
            ]
        except EmailNotValidError:
            raise ValueError("Use plain email addresses without display names") from None

    @field_validator("subject")
    @classmethod
    def single_line_subject(cls, value: str) -> str:
        if any(ord(char) < 32 for char in value):
            raise ValueError("Use a single-line subject")
        return value

    @field_validator("subject", "body")
    @classmethod
    def valid_unicode(cls, value: str) -> str:
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise ValueError("Use valid Unicode text") from None
        return value

    @model_validator(mode="after")
    def recipient_limit(self) -> "EmailProposal":
        if len(self.to + self.cc + self.bcc) > 20 or "\x00" in self.body:
            raise ValueError("Use at most twenty recipients and bounded plain text")
        return self


SCHEMAS: dict[str, type[ToolInput]] = {
    "salesforce_connection_check": SalesforceCheck,
    "calendar_availability": CalendarWindow,
    "calendar_events": CalendarEvents,
    "gmail_search": GmailSearch,
    "gmail_read": GmailRead,
    "gmail_draft": EmailProposal,
    "gmail_send": EmailProposal,
}
MODES: dict[str, tuple[str, ...]] = {
    "auto": tuple(SCHEMAS),
    "read": (
        "calendar_availability",
        "calendar_events",
        "gmail_search",
        "gmail_read",
        "salesforce_connection_check",
    ),
    "salesforce": ("salesforce_connection_check",),
    "chat": (),
    "calendar": ("calendar_availability", "calendar_events"),
    "gmail": ("gmail_search", "gmail_read"),
    "draft": ("gmail_draft",),
    "send": ("gmail_send",),
}


def permission(name: str) -> tuple[Service, frozenset[str]]:
    if name == "salesforce_connection_check":
        return "salesforce", SALESFORCE_SCOPES
    if name == "calendar_availability":
        return "calendar", frozenset({OPENID, CALENDAR})
    if name == "calendar_events":
        return "calendar", frozenset({OPENID, CALENDAR_READ})
    if name in {"gmail_draft", "gmail_send"}:
        # Read permission also verifies the exact mailbox profile shown in write review.
        return "gmail", frozenset({OPENID, GMAIL_READ, GMAIL_COMPOSE})
    return "gmail", frozenset({OPENID, GMAIL_READ})
