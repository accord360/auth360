"""Finite customer-facing outcomes; upstream exception strings are never rendered."""


class FlowError(Exception):
    """A safe application error selected by trusted code."""

    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code = code
        self.status = status


MESSAGES = {
    "salesforce_unconfigured": (
        "Salesforce checking is not configured. Ask the operator to add its connection settings."
    ),
    "salesforce_unavailable": (
        "Salesforce could not complete the account check. No success is confirmed; try again later."
    ),
    "salesforce_connection_failed": (
        "Salesforce access is still unavailable after connecting. No account check succeeded. "
        "Start a new request after checking the connection."
    ),
    "invalid_request": "This request is invalid. Return to chat and try again.",
    "expired_session": "Your session expired. Sign in again to continue.",
    "invalid_callback": "Sign-in or connection could not be verified. Start again.",
    "changed_customer": "A different account returned. No task resumed.",
    "expired_task": "That request expired or changed. Start a new request in chat.",
    "connection_required": "Connect the service and approve this application's provider access.",
    "provider_unavailable": "The provider is unavailable. No success is confirmed.",
    "broker_connection_failed": (
        "Auth360 still could not provide usable service credentials after renewal. "
        "No service result was retrieved. Check the saved connection in Auth360."
    ),
    "broker_rate_limited": (
        "Auth360 temporarily limited credential requests. Your connection is retained; "
        "please try again in a minute."
    ),
    "google_api_disabled": (
        "Google rejected the request because this API is disabled for the OAuth project. "
        "Reconnecting will not fix this; the operator must enable the API."
    ),
    "google_rate_limited": (
        "Google temporarily limited this request. Your connection is retained; try again later."
    ),
    "google_domain_policy": (
        "Your Google Workspace policy blocks this request. Contact your Workspace administrator; "
        "reconnecting will not fix it."
    ),
    "google_forbidden": (
        "Google denied this request. Your connection is retained. "
        "The operator needs to check the API and account restrictions."
    ),
    "google_connection_failed": (
        "The connection completed, but Google still rejected the account or permissions. "
        "No answer could be retrieved. Reconnect the Google account in Auth360 and verify "
        "the requested permissions before starting a new request."
    ),
    "model_unavailable": "Gemini is unavailable or unconfigured. Ask the operator or retry.",
    "invalid_tool": "That operation is unsupported. No provider call was made.",
    "invalid_window": "Choose a future window of at most seven days within the next 31 days.",
    "email_sharing_required": "Allow selected email content to reach Gemini for this request.",
    "review_expired": "This email review expired, changed or was already used. Nothing was resent.",
    "write_uncertain": "The outcome is unknown. Inspect your mailbox before a new decision.",
    "capacity": "This example is busy. Retry later.",
    "context_limit": "That request contains too much content. Try summarizing fewer messages.",
    "cancelled": "The pending request was cancelled. No pending operation will resume.",
}


def message(error: FlowError) -> str:
    return MESSAGES.get(error.code, MESSAGES["invalid_request"])
