## Context

See proposal.md. The superseded example is a single Node server with native forms, memory-bound sessions and one Calendar action. The approved direction places Google API operations in the Python application and uses Auth360 exclusively for login and provider authorization. `broker-provider-authorization` must deliver its finalized contract first; this change must not reintroduce the retired executor as a shortcut.

## Goals / Non-Goals

**Goals:** A usable customer chat app demonstrating Gemini tool orchestration, two provider-service bindings, on-demand Connect/resume, and reviewed Gmail writes through Auth360-brokered authority.

**Non-Goals:** See proposal.md. Calendar remains free/busy-only; sales branding does not imply Salesforce, CRM automation or autonomous outreach.

## Decisions

1. **One Python example with a browser UI.** Rename/rebuild under `apps/examples/sales-genie`. Use FastAPI/Starlette and Jinja server-rendered pages, accessible native auth/confirmation forms and a small progressively enhanced chat interaction. Keep the default localhost port 3022 and backend `/callback` when compatible. A separate React/Start frontend was considered, but adds an independent build/BFF to a reproducible Python example. Auth360 hosted forms remain native SSR; consent identity and safe switching are clarified below.
2. **Explicit LangGraph state, LangChain tools, Gemini.** Use a LangGraph StateGraph with chat/model decision, validated tool proposal, authorization-required pause, write-review pause, execution and result nodes. LangChain's Google Gemini integration supplies the model and typed tool schemas. The Gemini model ID is server configuration, validated against a documented supported tool-calling model at implementation time; do not hard-code an assumed latest model or silently fall back to fixtures. Loop, time, message and output limits prevent unbounded runs. Use an in-memory checkpointer scoped to opaque customer/conversation IDs; credentials live in a separate server-only session vault, never in graph/checkpoint data. A create_agent-only loop was considered, but explicit graph states make OAuth resume and mutation confirmation boundaries reviewable.
3. **Auth360 owns all identity and grants.** Use a maintained OAuth/OIDC/JWT library to validate issuer, signature, audience, expiry, nonce, UserInfo subject, state and S256 PKCE. Login and provider grants remain separate. Maintain per-service/provider authorization references rather than one global connection bit or agent-selected grant ID. Construct Connect routes on the server and bind pending work for at most ten minutes to the same verified customer, session, conversation, requested provider scopes and frozen arguments. Exchange and consume callback state once, then resume a pending graph node once. Auth360 application assignment and connector scope allowances remain authoritative; administrative setup never impersonates customer consent.
4. **Google tools use provider permissions directly.** Calendar uses Google's free/busy permission and primary-calendar bounded availability. Gmail uses provider read permission for bounded search/get and the provider compose permission for remote drafts and sends; Google's compose scope also permits sending, so an application confirmation remains necessary for each send. Configure actual scope strings from official Google docs, without creating local action aliases. Use the official Google API client or bounded equivalent transport inside example-owned tools; no direct Google refresh credential or OAuth client secret is configured in Sales Genie. Fetch access through the Auth360 broker immediately before each tool operation and keep credentials only in trusted transport memory, not serialized tool arguments/results or graph context. Model outputs are untrusted and cannot choose identity, endpoint, mailbox owner or authorization URL.
5. **Human review belongs to the application.** Gemini may compose proposed email text locally without Gmail access. Creating a Gmail draft or sending needs current provider authority and an explicit native review form showing sending account, To/Cc/Bcc, subject and exact body. Freeze a normalized payload hash with the customer, conversation, operation, CSRF token and short expiry. Editing any value invalidates approval. Draft approval does not approve sending. Keep attachments and provider-selected arbitrary headers outside this version. Sanitize rendered email HTML and treat email content as untrusted; requested reading/summary discloses bounded data sharing with Gemini. LangSmith/default request-body and access-token tracing stay off unless explicitly configured with safe redaction.
6. **Write uncertainty is durable and honest.** Store minimal opaque operation IDs, customer/conversation binding, payload digests, admission/dispatch/outcome and safe provider identifiers in an example-local SQLite journal on a private persistent volume. Do not persist credentials or email bodies in that journal. Atomically consume approval before a write and mark dispatch intent before network I/O. A crash after intent is uncertain and must never cause graph replay, automatic retry, or an exactly-once claim about Gmail. Reconcile through safe read-only status where possible; otherwise explain uncertainty and require the customer to inspect their mailbox before making a fresh explicit decision. Use separate deterministic tests for this state machine; read-only retries remain bounded.
7. **Reproducible development and compatibility.** Use Pydantic Settings (`BaseSettings`) for `.env`, environment and mounted-secret loading, with `SecretStr` credentials excluded from repr/serialization and redacted validation errors. Use uv-managed supported Python, `pyproject.toml` and a lockfile with LangGraph, LangChain, the Google Gemini integration, web/templates, OAuth/JWT, Google API and test dependencies. Pin compatible versions during implementation using official docs and tests. Update the optional customer demo Compose overlay to run Sales Genie non-root, mount application/Gemini secrets privately and persist only its write journal. Support an external configured Customer Identity origin so the current managed Finsnap deployment can be used after an explicit compatible broker rollout. The example must not bootstrap or reset live data, silently add permissions or repin product images. Update all app/example indexes and remove Node code only after setup/tests and callback references migrate.

## Risks / Trade-offs

- Broker source contract is implemented separately, while target deployments may still run an older image → gate end-to-end acceptance on a compatible deployment and its actual contract; never use a provider-token export workaround against old APIs.
- OAuth or graph resume can replay earlier nodes → isolate side effects behind one-use operation admission and durable write evidence.
- Provider/API timeouts may follow successful sends → show uncertain outcome and prohibit automatic write retries.
- Email content is untrusted and may reach Gemini → explicit disclosure, bounded selection, no active rendering, trusted authorization and user-approved writes.
- Provider compose scopes are broader than draft-only permission → show their real semantics; enforce narrower UI intent in Sales Genie without inventing Auth360 action scopes.
- Single-process session/checkpoint state is ephemeral → document restart/logout behavior and isolate customers; preserve only the minimum write journal across restarts.

## Migration Plan

1. Implement and validate `broker-provider-authorization` first; consume its actual public contracts.
2. Build the Python browser/login/Connect slice with deterministic model and fake OAuth/provider fixtures, explicitly test-only.
3. Add Gemini and Google tools plus reviewed writes, then port callback/refresh/isolation regressions from the Node example.
4. Validate local/container builds and controlled browser journeys; update setup and references before deleting the old runtime.
5. Rehearse real Google and Gemini only with operator-supplied private configuration and a dedicated test account. Confirm each exact test email before sending; record model/provider evidence separately. No automatic real messages or live permission changes occur during planning.

## Sources

- LangChain Google Gemini integration: https://docs.langchain.com/oss/python/integrations/chat/google_generative_ai
- LangGraph interrupts: https://reference.langchain.com/python/langgraph/types/interrupt
- Gmail scopes: https://developers.google.com/workspace/gmail/api/auth/scopes
- Gmail draft creation: https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.drafts/create
- Gmail sending: https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send
- Calendar free/busy: https://developers.google.com/workspace/calendar/api/v3/reference/freebusy/query

## Final broker contract to consume

Use the independent [provider authorization contract](../../../docs/customer-provider-authorization.md).
Login scopes remain `scope=openid profile email`. A hosted Connect request supplies its service
`connector_id`, exact space-separated upstream `provider_scope` (including Google's `openid`
account-proof permission), and `resource=<directory issuer>/provider-authorizations`, with the
registered exact callback, state, nonce and S256 PKCE. The authenticated code exchange returns
`provider_authorization_id` beside the local OAuth token family. Keep both only in the backend.

POST `/v1/identity-directories/{directory}/provider-authorizations/{id}/access-token` uses matching
confidential-client HTTP Basic and JSON `{ "subject_token": "LOCAL_BROKER_ACCESS_TOKEN" }`.
Consume `access_token`, `token_type`, actual `scope` and `expires_in`; the separate
`authorization_expires_in` describes local permission to obtain credentials, not a shorter
provider token lifetime. Never request/export refresh tokens, use a customer/admin session as
this subject token, or turn these values into graph messages/checkpoints. Handle consent,
reconnect, revocation and retry errors without falling back to the retired action executor.

## Hosted consent identity clarification

Shared native consent shows the approving customer's current API-owned display name
and identifier through the directory /me endpoint. It never reads administrator
identity. A browser-CSRF-protected account switch clears only the directory UI
session. An unbound interaction retains its proof/state/PKCE context for fresh login;
an already bound interaction must be denied through the API before its UI proof is
cleared, and the user must restart the application request. Existing API rules that
reject customer/session substitution remain unchanged. Provider account selection
remains separate from the Auth360 customer identity.

## Workspace and failed-request recovery

The repository root is a non-distributable uv project with Sales Genie as a
workspace dependency/member, one root lockfile and a shared root `.venv`. Root dev
dependencies include Ruff and ty. All groups install reproducibly from the root;
member commands still use the same environment. The `sales-genie` console entry point starts the API and native client together; root launches select the member directory for private `.env` and journal paths. Container builds consume the root
manifest/lock and member source without copying local configuration. Editor imports
resolve against the root environment; mypy remains an additional member check.

Only LangGraph task interrupts represent pending Connect, sharing or review. A
failed/cancelled run retires its checkpoint, cancels unused write approval, clears
pending OAuth context, and preserves the durable write journal. Completed visible
conversation survives; incomplete tool traces cannot poison the next request or
replay effects. Up to five read proposals per model response are validated together
then executed sequentially through existing authorization/sharing boundaries,
within the eight-call request limit. Batched mutations are rejected before effects.
The model context is capped at 40,000 characters to accommodate five bounded email
reads; Gmail search is explicitly a limited selection, never a total unread count.

## Recent authentication before provider approval

Provider consent requires an Auth360 customer session issued within five minutes.
Sales Genie Connect requests therefore set the existing supported `prompt=login`
parameter, which the API forwards to native hosted login before the interaction
is bound. Ordinary application login keeps normal SSO. The provider callback
still rejects a different customer. No freshness rule is weakened and a failed
bound interaction is never rebound to a new session; users cancel old pending
work in chat and initiate a new Connect request.

## Post-connection provider errors and continuation

Google HTTP 403 is not synonymous with revoked authority. The bounded transport
keeps only fixed safe categories from Google's legacy error reasons/ErrorInfo;
API-disabled, rate/quota, Workspace policy and unknown forbidden errors retain
local grants and produce truthful messages. Authentication/missing-scope failures
may request connection, but each service can complete that attempt only once per
request before failing visibly rather than looping through identical consent.
Distinct services may still connect within one task. No upstream response text,
URL, email content or credential enters diagnostics. Callback and request-bound
email-sharing resume the original operation, then run search/read/model to answer
without asking the customer to type the task again.

## Explicit provider account renewal in the UI

An existing account must use the API's owned `reconnect_id` flow rather than a
new-connection request for the same upstream subject/scope set. Native application
consent renders a reconnect action per eligible connection alongside a separately
labeled different-account action. Each reconnect retains `return_to_consent` and
the exact API-projected provider scopes. The customer connection list exposes
the same explicit owned reconnect action. Existing backend subject, customer,
session and generation checks remain authoritative; successful reconnect
invalidates old application approvals, so returning consent must approve the new
generation. No API schema or persistence migration is required.

## Compact connection management

The customer connection list uses a shared CustomerConnections view with a compact
service row hierarchy, semantic status, native Connect/Reconnect forms and quiet
secondary add-account actions. Raw provider account IDs and account management
links sit in native details; short account labels do not invent profile names or
email addresses. A single list replaces the duplicate generic table. Disabled
services still surface owned account management, and pagination stays available.
A compact dismissible notice preserves errors without a full-width saturated
error banner. Layout uses existing semantic colors, shadcn controls and Lucide
icons across mobile/desktop and all supported themes.

## Complete application-origin return and Unicode results

Provider callback navigation uses a verified protected interaction return context
for success and failure, checked before the API callback is invoked. Account-origin
flows retain their separate destination. Native consent obtains owned connection
metadata independently of the eligible approval set so reconnect-required accounts
still expose an explicit reconnect action; readiness/ownership/generation remain
API-enforced and only ready eligible connections appear in approval selection.

Sales Genie's Gmail Connect form discloses selected bounded email sharing with
Gemini for the frozen task. Its CSRF-protected operation-bound submit records that
approval only in private pending OAuth state. The verified callback carries it
through the Connect graph interrupt; it cannot approve another task or a write.
Already-connected read requests retain their explicit per-request sharing step.
Tool result JSON preserves Unicode and keeps the existing character/context
bounds; over-limit results are not mislabeled as provider outages.

## Avoid duplicate credential delivery during routing

The live failure after callback was traced to HTTP 429 from Auth360's existing
ten-per-minute broker identifier bucket, before a Google request. Graph routing
previously fetched a credential and discarded it; the actual Google operation
then fetched another. Search plus five reads exceeded the bucket. Routing now
checks only local grant metadata; each actual operation still obtains a fresh
broker authorization immediately before dispatch. No credentials are cached in
graph state, and backend rate limits remain unchanged. Broker 429 retains the
grant and has a specific safe outcome rather than requesting reconnection.


## Calendar event and holiday lookup

Add calendar_events alongside existing bounded free/busy. Its validated arguments
select primary or subscribed holiday calendars, an explicit timezone-aware window
of at most 366 days (past dates allowed), optional bounded text query and at most
50 results. Holiday calendars are discovered from the customer's CalendarList,
never inferred from locale or fetched through model-selected IDs/URLs. Scan at
most three subscribed holiday calendars and report truncation/pagination rather
than claiming complete coverage. Keep all-day dates and exclusive end dates.
Return only calendar labels, event titles and dates/timezone; omit attendees,
attachments, descriptions and links. Calendar contents are untrusted model data.

Use Google's calendar.readonly scope for event/calendar-list reads, requested only
by this tool. Existing free/busy scopes do not grant event access. Auth360 remains
the credential broker and stores refresh tokens; operator connector/application
scope allowlists must include the new read-only scope, followed by customer
Google and application consent. No Calendar writes. The model clarifies ambiguous
holiday intent and uses Calendar, not Gmail, when the user specifies their calendar.


## Current-turn Calendar routing and week availability

For explicit Calendar/availability requests without email intent, automatic mode
binds Calendar-only tools for that turn. Earlier suggestions to search Gmail do
not select the next request's service; mixed-service tasks retain automatic mode.
Availability permits a future range up to seven days within 31 days, so next-week
queries can use one primary free/busy request with existing permissions. Unknown
timezones are clarified. No event-reading scope is needed for free/busy.


## Revision-checked provider scope catalog updates

The native connector edit form already exposes scopes, but its API UPDATE matched
the submitted scopes against the stored scopes instead of saving them. Permit
validated scope-catalog edits via the same authorized, audited, expected-revision
update. Keep provider endpoints, provider client ID, kind and embedded custom
provider configuration immutable. Preserve the saved secret when blank. Connector
revision increments invalidate pending consent and existing broker authorizations;
application allowlists and new customer consent remain separate prerequisites.
No migration or direct runtime database mutation is needed.


## Expired provider credential recovery after app consent

An application approval may finish before the first broker delivery discovers that
an expired saved Google credential cannot refresh. Preserve the broker's fixed
409 provider_reconnect_required/provider_consent_required categories; do not blame
a Google API call that did not happen. Permit one further request-bound Connect
pause that explicitly explains provider renewal, retaining the frozen operation
and sharing approval. The Auth360 hosted page directs the customer through actual
provider renewal. At most two completed Connect callbacks per service per task
(one initial approval and one renewal) prevent looping. Generic denials and Google
API failures do not gain retries. Never replay an outcome-unknown refresh token,
retry writes, relax scope checks or reset stored credential fences.


## Account-origin connection freshness handoff

Connect from customer Connections can encounter the existing API five-minute fresh
authentication requirement despite an otherwise valid session. On a 401 from that
account-origin start only, redirect to native customer login with a five-minute
browser-bound sealed return to the exact same-directory Connections page. After
login, consume that return and let the customer select Connect again; never replay
the POST for a potentially different customer. An application-bound interaction
never follows this substitution path and retains existing session binding rules.
Salesforce remains provider connection configuration, not a new Sales Genie CRM tool.


## Maintenance health gate

A managed UI rollout must keep the normal observer stopped until replacement
containers pass health checks. Targeted Compose up now uses --wait with a bounded
90-second timeout. The helper returns successfully only after running/healthy
convergence, so restarting the observer cannot mistake normal startup for drift.
Real unhealthy runtimes still fail closed and require the existing Retry action.

## Salesforce token-response compatibility

The live Salesforce connection consumes its one-use callback but previously could
not save credentials: the shared adapter requires `expires_in`, which the
Salesforce web-server response omits. The existing Salesforce preset now resolves
missing expiry by POSTing the received token and registered client credentials to
`/services/oauth2/introspect` on the exact configured My Domain. Authorization,
token and userinfo endpoints must match that preset; returned `instance_url` and
`id` URLs never select credential destinations. No persisted configuration or
credential migration is required.

Both connect and fenced refresh require active introspection, matching client ID,
a future bounded `exp`, and actual scopes matching any token-response scopes.
Missing, expired, over-limit or changed metadata fails closed without fabricated
expiry or replay of uncertain refresh. Small clock/persistence and userinfo time
are deducted from remaining lifetime. Generic providers still require their own
explicit supported expiry; no universal fallback is introduced.

Exchange diagnostics contain only fixed stage names and sanitized dependency
categories, never upstream error text, response bodies, identifiers or tokens.
The customer error notice refers to the service rather than naming Google for
every provider. Customer ownership, fresh login, PKCE, one-use callback, encrypted
custody and later separate application authorization remain unchanged.

## Account presentation versus permission grants

Connections with the same exact opaque provider subject within one connector
represent one displayed account. Separate consent-scope records remain separate
credentials and authorizations; grouping does not merge or delete them. The
service count uses loaded distinct accounts, and one account row identifies each
permission set with its own exact reconnect selector and permissions/disconnect
link. Calendar free/busy and read-only sets are labeled Calendar availability
and Calendar events. Expanded details show actual scopes and individual status.
Unknown subjects stay separate and matching display suffixes never establish
account identity. Other services, pagination and disabled-service management
retain their existing boundaries.

## One account reconnect and provider email labels

The account row has one Reconnect button. The server resolves its selector through
customer-owned metadata, loads all matching exact provider subjects within that
connector, and queues at most ten active/reconnect-required grants. Each grant
keeps its original exact consent scopes and generation. A short-lived sealed
continuation binds the queue to browser, directory, connector, customer session,
subject and initial generations. Successful one-use callbacks advance the queue;
cancellation, stale generations, identity changes or failures stop it. Fresh-login
redirects return to Connections without replaying the account POST. Explicitly
disconnected grants are excluded. Individual application consent remains separate.

A nullable provider-returned email is stored as display metadata, never as an
identity key or an inferred customer-login match. Old Google records first run an
identity-only `openid email` confirmation against the existing account with PKCE,
recent customer auth and one-use state. Its credentials are dropped, never put in
business-token custody or delivered to applications. Only the matching subject
and frozen generation can update the email label on that customer's matching
connections. Actual business scopes, credentials and app approvals remain unchanged
by the identity-only step. Then the existing per-grant reconnects run normally.
Providers that return an email during ordinary connect/reconnect update that
label directly. Unknown email is stated honestly until provider confirmation.
