"""One identity-only Salesforce read; endpoints and credentials are never tool arguments."""

import re
import time
from typing import Any

from .config import Config
from .errors import FlowError
from .oauth import SALESFORCE_SCOPES, Broker, NeedConnection
from .sessions import Session
from .tools import SalesforceCheck
from .transport import JsonTransport


class SalesforceTools:
    def __init__(self, config: Config, broker: Broker, transport: JsonTransport):
        self.config, self.broker, self.transport = config, broker, transport

    async def check(self, session: Session, _: SalesforceCheck) -> dict[str, Any]:
        if not self.config.salesforce_connector_id:
            raise FlowError("salesforce_unconfigured")
        credential = await self.broker.credential(session, "salesforce", SALESFORCE_SCOPES)
        session.require_current()
        if min(credential.expires, credential.authorization_expires) <= time.time():
            raise NeedConnection("salesforce", SALESFORCE_SCOPES)
        try:
            result = await self.transport.request(
                "GET",
                self.config.salesforce_origin + "/services/oauth2/userinfo",
                headers={"Authorization": "Bearer " + credential.access.get_secret_value()},
                limit=16384,
                follow_redirects=False,
            )
        except FlowError as error:
            if error.status == 401:
                session.grants.pop("salesforce", None)
                raise NeedConnection("salesforce", SALESFORCE_SCOPES) from None
            raise FlowError("salesforce_unavailable", error.status) from None
        session.require_current()

        def field(name: str, maximum: int = 256) -> str:
            value = result.get(name)
            if (
                not isinstance(value, str)
                or not 1 <= len(value) <= maximum
                or any(ord(c) < 32 or ord(c) == 127 for c in value)
            ):
                raise FlowError("salesforce_unavailable", 502)
            return value

        field("sub", 512)  # Verify presence, but never follow provider-supplied URLs.
        organization, user = field("organization_id"), field("user_id")
        if not re.fullmatch(
            r"00D[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?", organization
        ) or not re.fullmatch(r"005[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?", user):
            raise FlowError("salesforce_unavailable", 502)
        return {
            "account": field("preferred_username"),
            "name": field("name"),
            "organization_id": organization,
            "status": "verified",
            "scope": "Account and organization check only; CRM records and writes were not tested.",
        }
