"""Example-owned, fixed-destination Google tools. Auth360 supplies authorization only."""

import base64
import json
import logging
import re
from datetime import UTC, datetime
from email.message import EmailMessage
from email.policy import SMTP
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote

from email_validator import EmailNotValidError, validate_email

from .errors import FlowError
from .oauth import Broker, NeedConnection, ProviderCredential
from .sessions import Session
from .tools import CalendarEvents, CalendarWindow, EmailProposal, GmailRead, GmailSearch, permission
from .transport import JsonTransport


class PlainText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self.hidden += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"}:
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)


def message_text(payload: object, depth: int = 0) -> str:
    """Never fetch or decode attachment bodies, links, images, scripts or arbitrary MIME types."""
    if not isinstance(payload, dict) or depth > 5 or payload.get("filename"):
        return ""
    body = payload.get("body", {})
    mime = payload.get("mimeType")
    text = ""
    if (
        isinstance(body, dict)
        and not body.get("attachmentId")
        and mime in {"text/plain", "text/html"}
    ):
        encoded = body.get("data", "")
        if isinstance(encoded, str) and len(encoded) <= 32768:
            try:
                text = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode(
                    "utf-8", "replace"
                )
            except (ValueError, TypeError):
                text = ""
            if mime == "text/html":
                parser = PlainText()
                parser.feed(text)
                text = " ".join(parser.parts)
    parts = payload.get("parts", [])
    if isinstance(parts, list):
        text += "\n".join(filter(None, (message_text(part, depth + 1) for part in parts[:32])))
    return text[:4000]


class GoogleTools:
    def __init__(self, broker: Broker, transport: JsonTransport):
        self.broker = broker
        self.transport = transport

    async def request(
        self, session: Session, credential: ProviderCredential, method: str, url: str, **kwargs: Any
    ) -> dict[str, Any]:
        session.require_current()
        try:
            response = await self.transport.request(
                method,
                url,
                headers={"Authorization": "Bearer " + credential.access.get_secret_value()},
                **kwargs,
            )
        except FlowError as error:
            # Only fixed application categories/status; never provider bodies or URLs.
            logging.getLogger(__name__).warning(
                "Google tool failed: category=%s status=%d", error.code, error.status
            )
            raise
        session.require_current()
        return response

    async def calendar(self, session: Session, args: CalendarWindow) -> dict[str, Any]:
        service, scopes = permission("calendar_availability")
        token = await self.broker.credential(session, service, scopes)
        try:
            response = await self.request(
                session,
                token,
                "POST",
                "https://www.googleapis.com/calendar/v3/freeBusy",
                json={
                    "timeMin": args.start.isoformat(),
                    "timeMax": args.end.isoformat(),
                    "items": [{"id": "primary"}],
                },
            )
        except FlowError as error:
            if error.status == 401 or error.code == "google_scope_required":
                session.grants.pop(service, None)
                raise NeedConnection(service, scopes) from None
            raise
        calendars = response.get("calendars")
        if not isinstance(calendars, dict) or not isinstance(calendars.get("primary"), dict):
            raise FlowError("provider_unavailable", 502)
        calendar = calendars["primary"]
        busy = calendar.get("busy")
        if calendar.get("errors") or not isinstance(busy, list) or len(busy) > 512:
            raise FlowError("provider_unavailable", 502)
        intervals = []
        try:
            for item in busy:
                start = datetime.fromisoformat(item["start"]).astimezone(UTC)
                end = datetime.fromisoformat(item["end"]).astimezone(UTC)
                if end <= start or end <= args.start or start >= args.end:
                    raise ValueError
                intervals.append(
                    {
                        "start": max(start, args.start).isoformat(),
                        "end": min(end, args.end).isoformat(),
                    }
                )
        except (ValueError, TypeError, KeyError):
            raise FlowError("provider_unavailable", 502) from None
        return {"start": args.start.isoformat(), "end": args.end.isoformat(), "busy": intervals}

    async def events(self, session: Session, args: CalendarEvents) -> dict[str, Any]:
        service, scopes = permission("calendar_events")

        async def get(path: str, params: dict[str, Any]) -> dict[str, Any]:
            credential = await self.broker.credential(session, service, scopes)
            try:
                return await self.request(
                    session,
                    credential,
                    "GET",
                    "https://www.googleapis.com/calendar/v3/" + path,
                    params=params,
                    limit=262144,
                )
            except FlowError as error:
                if error.status == 401 or error.code == "google_scope_required":
                    session.grants.pop(service, None)
                    raise NeedConnection(service, scopes) from None
                raise

        calendars = [("primary", "Primary calendar")]
        partial = False
        if args.calendar == "holidays":
            listed = await get(
                "users/me/calendarList", {"maxResults": 250, "minAccessRole": "reader"}
            )
            items = listed.get("items", [])
            if not isinstance(items, list) or len(items) > 250:
                raise FlowError("provider_unavailable", 502)
            calendars = []
            for item in items:
                if not isinstance(item, dict):
                    raise FlowError("provider_unavailable", 502)
                identifier, label = item.get("id"), item.get("summary", "")
                if (
                    not isinstance(identifier, str)
                    or not 1 <= len(identifier) <= 1024
                    or not isinstance(label, str)
                ):
                    raise FlowError("provider_unavailable", 502)
                if item.get("deleted") or item.get("hidden"):
                    continue
                if (
                    identifier.endswith("#holiday@group.v.calendar.google.com")
                    or "holiday" in label.casefold()
                ):
                    if identifier not in {key for key, _ in calendars}:
                        calendars.append((identifier, label[:80]))
            partial = bool(listed.get("nextPageToken")) or len(calendars) > 3
            calendars = calendars[:3]
        result: dict[str, Any] = {
            "calendars": [label for _, label in calendars],
            "events": [],
            "truncated": partial,
            "all_day_end_dates_exclusive": True,
        }
        for index, (identifier, _) in enumerate(calendars):
            remaining = args.max_results - len(result["events"])
            if remaining <= 0:
                result["truncated"] = True
                break
            params: dict[str, Any] = {
                "timeMin": args.start.isoformat(),
                "timeMax": args.end.isoformat(),
                "singleEvents": "true",
                "orderBy": "startTime",
                "maxResults": remaining,
                "showDeleted": "false",
            }
            if args.query:
                params["q"] = args.query
            response = await get("calendars/" + quote(identifier, safe="") + "/events", params)
            items = response.get("items", [])
            if not isinstance(items, list) or len(items) > remaining:
                raise FlowError("provider_unavailable", 502)
            result["truncated"] |= bool(response.get("nextPageToken"))
            for item in items:
                if not isinstance(item, dict):
                    raise FlowError("provider_unavailable", 502)
                if item.get("status") == "cancelled":
                    continue
                title = item.get("summary", "Untitled event")
                if not isinstance(title, str):
                    raise FlowError("provider_unavailable", 502)
                dates = {}
                for key in ("start", "end"):
                    value = item.get(key)
                    if not isinstance(value, dict):
                        raise FlowError("provider_unavailable", 502)
                    kind = "date" if "date" in value else "dateTime"
                    date_value = value.get(kind)
                    if not isinstance(date_value, str) or len(date_value) > 50:
                        raise FlowError("provider_unavailable", 502)
                    dates[key] = {kind: date_value}
                event = {"calendar": index, "title": title[:120], **dates}
                if (
                    len(
                        json.dumps(
                            {**result, "events": [*result["events"], event]}, ensure_ascii=False
                        )
                    )
                    > 9000
                ):
                    result["truncated"] = True
                    return result
                result["events"].append(event)
        return result

    async def gmail_read_request(
        self, session: Session, path: str, **kwargs: Any
    ) -> dict[str, Any]:
        service, scopes = permission("gmail_read")
        credential = await self.broker.credential(session, service, scopes)
        try:
            return await self.request(
                session,
                credential,
                "GET",
                "https://gmail.googleapis.com/gmail/v1/users/me/" + path,
                **kwargs,
            )
        except FlowError as error:
            if error.status == 401 or error.code == "google_scope_required":
                session.grants.pop(service, None)
                raise NeedConnection(service, scopes) from None
            raise

    async def search(self, session: Session, args: GmailSearch) -> dict[str, Any]:
        response = await self.gmail_read_request(
            session, "messages", params={"q": args.query, "maxResults": args.max_results}
        )
        messages = response.get("messages", [])
        if not isinstance(messages, list):
            raise FlowError("provider_unavailable", 502)
        identifiers = [
            item.get("id") for item in messages[: args.max_results] if isinstance(item, dict)
        ]
        if any(
            not isinstance(item, str) or not re.fullmatch(r"[a-fA-F0-9]{1,128}", item)
            for item in identifiers
        ):
            raise FlowError("provider_unavailable", 502)
        return {"message_ids": identifiers}

    async def read(self, session: Session, args: GmailRead) -> dict[str, Any]:
        response = await self.gmail_read_request(
            session,
            "messages/" + args.message_id,
            params={"format": "full"},
            limit=1048576,
        )
        payload = response.get("payload", {})
        if not isinstance(payload, dict):
            raise FlowError("provider_unavailable", 502)
        values: dict[str, str] = {}
        headers = payload.get("headers", [])
        if not isinstance(headers, list):
            raise FlowError("provider_unavailable", 502)
        for header in headers[:100]:
            if isinstance(header, dict) and isinstance(header.get("value"), str):
                name = str(header.get("name", "")).lower()
                if name in {"subject", "from"}:
                    values[name] = header["value"][:500]
        return {
            "message_id": args.message_id,
            "subject": values.get("subject", ""),
            "from": values.get("from", ""),
            "untrusted_email_text": message_text(payload),
        }

    async def account(self, session: Session, name: str) -> str:
        service, scopes = permission(name)
        token = await self.broker.credential(session, service, scopes)
        try:
            response = await self.request(
                session, token, "GET", "https://gmail.googleapis.com/gmail/v1/users/me/profile"
            )
        except FlowError as error:
            if error.status == 401 or error.code == "google_scope_required":
                session.grants.pop(service, None)
                raise NeedConnection(service, scopes) from None
            raise
        try:
            address = response.get("emailAddress")
            if not isinstance(address, str):
                raise ValueError
            checked = validate_email(address, check_deliverability=False, allow_smtputf8=False)
            if checked.ascii_email is None:
                raise ValueError
            return checked.ascii_email
        except (ValueError, EmailNotValidError):
            raise FlowError("provider_unavailable", 502) from None

    async def write(
        self,
        session: Session,
        name: str,
        args: EmailProposal,
        account: str,
        credential: ProviderCredential,
    ) -> None:
        if name not in {"gmail_draft", "gmail_send"}:
            raise FlowError("invalid_tool")
        message = EmailMessage(policy=SMTP)
        message["From"] = account
        message["To"] = ", ".join(args.to)
        if args.cc:
            message["Cc"] = ", ".join(args.cc)
        if args.bcc:
            message["Bcc"] = ", ".join(args.bcc)
        message["Subject"] = args.subject
        message.set_content(args.body)
        raw = base64.urlsafe_b64encode(message.as_bytes()).decode()
        path = "drafts" if name == "gmail_draft" else "messages/send"
        body = {"message": {"raw": raw}} if name == "gmail_draft" else {"raw": raw}
        # Deliberately no retry. Caller durably records dispatch intent before entering this method.
        session.require_current()
        # Do not turn a confirmed Google success into a rejection if logout races the response.
        await self.transport.request(
            "POST",
            "https://gmail.googleapis.com/gmail/v1/users/me/" + path,
            headers={"Authorization": "Bearer " + credential.access.get_secret_value()},
            json=body,
        )
