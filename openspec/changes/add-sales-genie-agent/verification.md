# Implementation evidence — 2026-11-08

## Prerequisite

`broker-provider-authorization` is archived with all 13 tasks complete and committed as
`dfb64c3` (`Broker provider authorization and archive completed change`). Its accepted
provider authorization specification and generated customer contracts agree on hosted
`provider_scope`, the broker audience, `provider_authorization_id`, and confidential
Basic authentication with a customer-subject `subject_token`.

Sales Genie consumes that contract directly. It does not invoke the retired action
executor or create Auth360 action definitions/scopes. Provider refresh credentials
remain in Auth360; application/provider/model secrets stay outside graph state.
The broker commit precedes this separate, currently uncommitted example change.

## Implemented

- Python 3.13 / uv locked package; FastAPI/Jinja native browser forms; Pydantic Settings
  `.env`, environment and mounted secret sources; excluded `SecretStr` fields and safe errors.
- Auth360 hosted login and per-service provider consent, maintained Authlib S256 and
  PyJWT signature/issuer/audience/nonce validation plus matching UserInfo subject.
- Explicit LangGraph with LangChain tool schemas/execution and configurable Gemini;
  same graph under scripted tests, no production fixture flag or model fallback.
- Frozen ten-minute Connect work, app/customer/session/conversation binding, one-use
  callback, fresh broker credentials before Google operations and safe local refresh rotation.
- Bounded primary Calendar free/busy and Gmail search/read; no attachments, active HTML,
  arbitrary endpoints, mailbox selection or credentials in model/checkpoint/browser outputs.
- Exact native Gmail draft/send review and separate single-use confirmations. SQLite
  hashes/context/outcomes, durable dispatch admission, concurrency exclusion, restart
  uncertainty, no write retry and customer mailbox-inspection acknowledgment.
- Non-root container, independent Compose overlay, persistent private journal, migrated
  setup/index links, and removal of the superseded Node example after replacement checks.

## Checks actually run

From `apps/examples/sales-genie`:

```sh
uv sync --frozen
uv run playwright install chromium
uv run pytest -q
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts
uv run mypy src
uv run python scripts/verify-container.py
```

Result: **50 pytest checks passed**, including a real headless Chromium/native-form
journey with a separate fixture authorization origin. Strict mypy passed for all 12
source modules; Ruff lint and format checks passed. Browser services and model responses
are controlled fixtures, not live Auth360/Google/Gemini acceptance.

The fixture journey signs in, rotates the opaque cookie, connects Gmail, returns to the
same task, reviews the exact sending account and draft, confirms once and signs out.
HTTP tests additionally cover send, forbidden form edits, duplicate submissions, CSRF,
origin, duplicate fields, body bounds, expiry, isolation and security headers. OAuth
fixtures exercise PKCE, state, nonce, issuer/audience/signature, UserInfo mismatch,
account substitution, replay, local refresh rotation/uncertainty, exact upstream scopes
and revoked broker authority. Graph/journal tests cover cancellation, changed/expired
work, read/write intent boundaries, bounded loops/data, secret canaries, concurrent
admission, provider timeout and restart evidence. Transport tests cover redirects,
oversized/malformed responses and safe provider failures.

From repository root:

```sh
docker build -f apps/examples/sales-genie/Dockerfile -t auth360-sales-genie .
openspec validate add-sales-genie-agent --strict
git diff --check
```

The container check uses disposable fixture credentials, UID 65532, Pydantic mounted
secrets, HTTP readiness, packaged HTML/CSS and a mode-0600 journal. It also verifies
missing configuration fails safely and removes its container and temporary files.
A separate `docker compose -f infra/customer/demo.compose.yml --profile customer-demo
config --quiet` passed using generated nonsecret fixture IDs and secret-file paths.
No platform or customer installation was started/upgraded by that check. No Rust/API
contract or frontend source changed here, so those unrelated suites were not rerun.

## Live acceptance prerequisites and limits

No live Gemini or Google consent/API call and **no outgoing email** occurred. No private
Sales Genie Google/Gemini runtime configuration was supplied for this implementation.
The README records the live procedure: compatible broker deployment, directory/signing
readiness, assigned customer and confidential agent application, Google connectors and
provider allowances, exact callbacks/test users, and a separate Gemini key/model. Use a
dedicated mailbox; verify the exact recipient/subject/body with the user before any
live send. Readiness proves configuration, not successful model/provider access.

The other chat handed off an existing Salesforce registration in directory
`52478ac5-b7fc-4df5-b14e-ae8249b5a3f0`, connector
`0b64462c-6e26-4079-9721-4acd04d31b22`, managed deployment
`f7a73e63-c96d-40d2-bdfa-723ad908581a`. Its stored credentials were not retrieved.
That running deployment predates this broker contract and does not request Salesforce
`api` through the old preset. No Salesforce customer OAuth/API call was verified.
Preserve that registration for a separately scoped Salesforce follow-up: Salesforce
business tools are an explicit non-goal of this approved Google example proposal.
It needs a compatible separately approved deployment rollout and customer/application/
signing setup; do not duplicate the registration or restore legacy action APIs.

## Handoff

Implementation checklist is complete on deterministic/container evidence. Live acceptance
remains explicitly unperformed for the prerequisites above. The change remains active
for review/archival; no example commit, push, release or live deployment was performed.

## Local runtime follow-up — 2026-11-08

The earlier missing-configuration notes describe the initial implementation check.
The operator subsequently authorized and completed local runtime configuration:

- Backed up customer and platform databases plus matching custody/configuration volumes
  into verified encrypted archives outside the repository. An isolated restore matched
  the customer schema/data. The candidate API passed readiness, broker-route availability
  and directory/customer/connector preservation checks on a restored, isolated copy.
- Applied the documented reviewed API/UI image-pin upgrade; existing installation,
  directories, signing/vault custody and Salesforce registration were preserved. Normal
  platform services and the managed customer services are healthy. A normal platform Retry
  recovered the earlier runtime_drift state to ready; the managed SMTP sidecar references
  the current API container namespace.
- Configured the Sales Genie directory signing key, an enabled agent with a confidential
  code/refresh/S256 application, exact localhost callback, provider allowances and connected
  service policy. Google client credentials are stored only in Auth360. The example's
  private, ignored mode-0600 .env contains only its Auth360 app credential, public connection
  identifiers and its separately supplied Gemini configuration.
- Added the requested public landing page with native Login and Sign up controls. Signup
  stays on the exact same-directory Auth360 hosted registration URL; open verified signup
  and verified-directory-member application admission allow new customers to sign in.
  No local password form or provider credential is rendered by Sales Genie.
- Found and fixed live Chrome form-action blocking when the issuer redirects to a separate
  hosted UI origin. SALES_GENIE_AUTH_UI_ORIGIN explicitly trusts that origin; it never uses
  a wildcard. Configuration rejects credential-bearing URLs, control/whitespace injection,
  signup on another origin/directory and signup query redirects. The optional Compose
  overlay exposes both the hosted origin and signup URL settings.
- Verified live Chrome Login reaches Auth360's hosted Sales Genie sign-in page and Sign up
  reaches its hosted account-creation page. Visually checked desktop and 390px mobile layout;
  mobile document width equals viewport width. Confirmed signup mail delivery metadata in
  the managed Mailpit inbox at localhost:34000, distinct from platform Mailpit at port 3180.

Current safe identifiers:

- Directory: 52478ac5-b7fc-4df5-b14e-ae8249b5a3f0
- Agent: 61dbfe13-ef0b-4563-8055-df162937ec2d
- Agent application: c45dd6fe-354d-4407-9c90-39b0710f8770
- Calendar connector: 1c3debaa-1368-4004-a513-7ff645fc370c
- Gmail connector: 78f15883-842d-4b0a-ab70-3705851bf667

Checks rerun after the landing/signup and hosted-origin changes:

```sh
.venv/bin/pytest -q
.venv/bin/ruff check src tests scripts
.venv/bin/ruff format --check src tests scripts
.venv/bin/mypy src
docker build -f apps/examples/sales-genie/Dockerfile -t auth360-sales-genie .
```

Result: **59 tests passed**, including Chromium flows allowing an explicitly configured
third hosted origin and rejecting that same origin when unconfigured. Ruff and mypy passed.
The rebuilt container includes the new landing stylesheet. These fixture tests remain
separate from live acceptance. Live Google consent/token delivery/tool calls and Gemini
inference have not been exercised, and no real email or draft was sent/created. Customer
signup/verification and explicit Google account consent remain user-owned steps. Readiness
continues to mean configured, not successful model/provider acceptance.

Final packaging checks also passed with the new static landing asset:
`.venv/bin/python scripts/verify-container.py` (non-root, mounted fixture secrets,
readiness, private journal, both stylesheets and safe missing configuration),
plus the independent demo Compose `config --quiet` with nonsecret fixture settings.
Google Calendar and Gmail APIs were enabled, exact connector callbacks were saved,
and the operator-approved Google account was added to the existing Testing-mode
consent screen. Actual customer Google consent and Gemini inference remain untested.

## Query-driven chat follow-up

The signed-in page now uses Sales Genie branding, conversation bubbles, and one
message composer. The task-mode dropdown, static email-sharing checkbox and
management header were removed. Automatic tool selection is the default; typed
Calendar/Gmail requests pause at the relevant Connect button when access is
missing. Gmail reading then pauses for explicit request-bound sharing consent
before any Google read. Consent is not carried into a later request. Read-only
automatic tasks cannot escalate to writes based on returned email/tool content.
Exact draft/send review and all existing broker checks remain in place.

Ruff, mypy and **64 tests passed**, including automatic Calendar/Gmail Connect,
connection-before-sharing, wrong approval/replay rejection, per-request context
isolation, read-to-write rejection, HTTP/native-form flow and the Chromium draft
journey without manual task-mode selection. The live customer typed a latest-mail
query and the updated chat displayed Connect Gmail automatically. This confirms
live model/tool selection; it does not establish a successful Gmail read or send.
The backend was restarted together with the completed template changes to avoid
the observed old-process/new-template automatic-mode mismatch.

## Hosted consent identity clarification

Both ordinary and provider consent now show the approving directory customer's
current profile name/identifier and Use a different account. The native POST
requires browser CSRF. An unbound request is retained for fresh login; a bound
request is denied and cleared before switching, so another identity cannot inherit
it. Administrator cookies are ignored for customer login, labels and switching.

Checks actually run: customer UI typecheck; 47 customer-ui unit tests; production
UI build; and three production-built, JavaScript-disabled browser cases against
an isolated disposable PostgreSQL fixture (administrator isolation, customer signup
and activation, and independent RP consent with the account-switch login path and
signature/issuer/audience/nonce/expiry verification). Runtime replica/session,
outage, missing-key, asset and log checks also passed. The targeted browser case
was made independent of another test's staged signing key before the successful
run. No customer deployment database was used as a test fixture.

Built and reviewed UI image
sha256:ed601e5d3afe7d3b6a75d6b43b405b08693319d3acc66436ef2807d30e6cb6e0
was applied through the documented UI-only upgrade helper with regular workers
stopped. Prior manifest backups were retained offline before the helper created
its next paired backups. API/database images, credentials and keys remain unchanged.
Managed UI and normal worker health passed. A separate live native consent preview
showed the approving customer and switch action; no access was approved during
that verification. Sales Genie remains configured and running on localhost:3022.

## Root uv workspace and failed-chat recovery

The root non-distributable Python project now includes the Sales Genie workspace
member, one root `uv.lock`, and root Ruff/ty dev dependencies. Root and member
commands resolve the same root `.venv`; `email_validator`, LangChain and LangGraph
imports were checked directly. The member lockfile was replaced by the shared
lock. The `sales-genie` console entry point starts the API and rendered chat
together; root invocation selects the member working directory to preserve private
`.env` and journal locations. Setup and Docker packaging use the workspace.

Fixed the invalid mode annotation at the validated HTTP boundary and the
contextmanager Generator annotation. The StateGraph construction has a narrow
cast for LangGraph's structural TypedDict bound that ty does not recognize;
application State and runtime validation remain typed.

Graph pending UI now requires an actual task interrupt. Failed runs retire their
checkpoints, clear pending OAuth, and cancel unused approvals without replaying
reads or writes or changing durable write outcomes. The visible conversation is
retained, and recovered email history cannot leak into later model context without
new request-sharing permission. Up to five read proposals are validated as a whole
and run sequentially through authorization/sharing; mixed mutation batches are
rejected before effects. Model context is bounded at 40,000 characters to fit five
bounded reads, and oversized context gets specific guidance instead of a busy
message. Search instructions distinguish selected results from total unread mail.

Checks actually run from the root:
- `uv sync --frozen --all-packages --all-groups` and member import/interpreter/entry-point checks.
- `uv run --frozen ty check`: passed for Sales Genie source.
- `uv run --frozen ruff check apps/examples/sales-genie` and Ruff format check: passed.
- `uv run --frozen --all-groups mypy --config-file apps/examples/sales-genie/pyproject.toml apps/examples/sales-genie/src`: passed, 12 source files.
- `uv run --frozen --all-groups pytest apps/examples/sales-genie/tests -q`: 69 passed, including Chromium/native recovery then reviewed draft, five-message summary, failed-node/new-request, capacity recovery, no email-context carryover and rejection of write batches.
- Root-context Docker build with the shared lock: passed. `uv run --frozen python apps/examples/sales-genie/scripts/verify-container.py`: passed non-root startup, mounted fixture secrets, readiness, private journal, assets and safe missing-configuration failure. Disposable fixture container cleaned up.

The local app was restarted using the root environment after verification. Its
ephemeral customer session must be re-established. These checks used controlled
Google/Gemini fixtures; no live mailbox summary or send is claimed. The Python
3.14 test run reports upstream LangSmith asyncio deprecation warnings.

## Provider Connect recent-sign-in fix

The user's screenshot/recording showed provider connection failing with sign-in
guidance and provider approval failing with a generic invalid-request message.
Read-only deployment metadata showed that the failing provider interaction was
unconsumed, unexpired and on the current client revision, but its customer session
was issued about fourteen minutes earlier. The API requires a session issued
within five minutes for provider approval; no freshness policy was changed.

Sales Genie now adds the supported `prompt=login` to Gmail/Calendar provider
authorization requests, so native hosted login establishes a fresh customer
session before the interaction binds. Ordinary application login retains SSO.
Existing customer-substitution, PKCE, state, nonce and frozen-request checks remain.
The README explains how to abandon an old failed consent request and reconnect.

Checks actually run: Sales Genie pytest **71 passed**, including two new Gmail/
Calendar fresh-login prompt and bound-callback cases plus the existing Chromium
Connect/review flow (now asserting prompt propagation); Ruff lint/format and ty
passed; mypy passed. `vp test run --project customer-ui src/server/hosted-login.test.ts`
passed both native UI tests (forced fresh customer login and ordinary SSO).
OpenSpec strict validation and diff whitespace checks passed. Local Sales Genie
was restarted after these checks. Live Google approval remains a user action; no
mailbox contents were fetched or provider permission granted during this fix.

## Live customer-owned Gmail broker evidence

Read-only status/audit queries on 2026-11-08 confirmed one ready Gmail customer
connection with encrypted refresh material, two currently active Sales Genie
provider authorizations and 24 successful credential-delivery audit events.
Queries returned only status flags and aggregate counts, never token/ciphertext
values or customer identifiers. The stored access token was still unexpired and
the refresh fence was zero, so this confirms live custody/consent/broker delivery,
not a completed live refresh-token exchange. No ready Calendar connection was
present in this check. Source inspection confirms the broker calls the trusted
refresh coordinator before final authority validation and access-token delivery.
No live refresh was forced, grants changed, or mailbox contents fetched for this
verification. Actual Google renewal after expiry remains unverified live.

## Repeated Connect after provider consent

Live customer UI still displayed Connect Gmail after consent. Read-only audit
metadata showed broker token delivery immediately after that consent, so successful
broker delivery alone had not established a successful downstream Gmail read.
Google Cloud's Gmail API page showed Enabled; no setting was changed. The prior
transport discarded the Google error body and every Google 401/403 became a new
Connect request. The exact historical Google rejection reason cannot be recovered
from those discarded responses and is not claimed here.

The transport now extracts only fixed safe Google error categories. API-disabled,
Workspace policy, quota/rate and unknown forbidden errors retain valid grants and
show actionable failures. Authentication/scope failures stop after a completed
same-service connection attempt in the current task rather than loop through
consent. Different services may still connect in one task. Diagnostics contain
fixed category and HTTP status only, with no upstream text or request data.

Checks actually run: **83 Sales Genie tests passed**, including safe reason
classification and secret canaries, four full native HTTP post-consent failure
cases, and callback → request-sharing → search → read → answer with one original
chat message. Existing Chromium, isolation, write-review and journal cases passed.
Ruff lint/format, ty, mypy, OpenSpec strict validation and whitespace checks passed.
Local Sales Genie was restarted and readiness returned 200. The customer was asked
to retry the live summary to identify the remaining provider error safely; a live
mailbox answer is not yet verified.

## Existing-account reconnect repair

The live safe diagnostic identified Google HTTP 401. The customer's reconnect
attempt then returned a conflict while the original Gmail connection remained
at generation one. Source showed that the consent Connect button sent a new
connection request despite an eligible existing account. The API rejects a
duplicate subject/scope connection and compensates failed saves with provider
revocation; this may explain the rejected saved Google token, but historical
provider revocation effects are not claimed as directly observed.

Native consent and the customer list now expose explicit owned reconnect forms
with reconnect_id. Consent renewal retains exact requested scopes and protected
return-to-consent state. The existing API's owner/session/account/generation checks
and approval invalidation remain unchanged. No schema/API migration was needed.

Checks run: UI typecheck, 50 UI unit tests, production build, five production-built
Chromium journeys plus runtime checks against disposable PostgreSQL, and the
ignored real-PostgreSQL test
`personal_connection_callback_is_owned_one_use_and_generation_bound` (passed with
a newly created isolated CREATEDB fixture; same-account generation advanced one
to two, foreign account/customer and replay rejected). Root-context UI image
sha256:fcbfc2178c1fd852daaac4029f602aca357eb457b7951773a73914d67a6d90b6
was deployed using the documented UI-only helper, retaining prior inventories
offline. Managed UI and normal worker health passed. The customer's screenshot
confirmed the new controls were live; Gmail still required fresh user-owned Google
consent to replace its old credential. API/data/keys were retained.

## Compact Connections UI

Replaced the oversized service-card grid and duplicated generic connection table
with the shared CustomerConnections view: one bounded service list, semantic
connection status, native primary Connect/Reconnect actions, a quiet add-account
action and native expandable account identifiers/management links. Opaque IDs
are shortened in the main view rather than represented as invented email or
profile names. Unavailable services retain owned-account management, pagination
remains available, and errors use a compact dismissible notice.

Checks actually run on the final source: Customer UI typecheck, 50 unit tests,
production UI build, and five production Chromium cases with runtime
restart/replica/outage/key/asset/log checks against an isolated disposable
PostgreSQL fixture. The connection browser case now verifies the single list,
Reconnect and absence of duplicate filtering UI across mobile themes. Exported
desktop and mobile screenshots were visually inspected before deployment.
Formatting and whitespace checks passed.

Reviewed UI image
sha256:688f5a334ab6e69b276070f48d93e0797c6e648686daa9b8346197d5cd384964
was deployed using the UI-only helper with previous inventories retained offline
at /private/tmp/auth360-consent-ui-upgrade-4a5a36dd330f. Managed UI and normal
worker are healthy. API/database/keys and Google credentials were not changed.
The original live Gmail 401 still requires the customer to complete the corrected
owned reconnect and Google consent; the layout change is not evidence of a
successful live Gmail summary.

## User-requested stack restart

Restarted all 13 previously running containers in the root Auth360 Compose project
and the local Sales Genie process, preserving containers' volumes, private keys,
configuration and stored credentials. The deployment worker was stopped while
dependencies restarted. Customer Identity readiness initially remained unavailable
until the Mailpit containers were restarted after their API containers to rejoin
the current shared network namespaces; namespace equality and readiness recovery
were verified. Web consoles/gateway were then restarted and the normal worker
returned healthy. All configured container health checks passed; Jaeger is running
without a configured health check. Sales Genie, managed Customer Identity and
platform sign-in API readiness returned 200, as did both Mailpit UIs.

Sales Genie ephemeral sessions were cleared. No Google token refresh/reconnect was
forced. Before restart, read-only metadata showed Gmail still at consent generation
one, reconnect_required with an uncertain renewal outcome. Restart preserves that
state and does not establish a working Gmail read. The customer's calendar-event
query also exceeds the currently implemented primary free/busy tool; event listing
has not been implemented or claimed.


## Application-origin return, Unicode results and broker delivery regression

The protected UI callback now returns app-origin flows to their original consent
interaction on success, cancellation and safe API failure; changed browser
interaction bindings are rejected before callback execution. Native consent also
shows owned reconnect-required accounts independently of the eligible approval
selection. Gmail Connect discloses bounded selected email sharing with Gemini for
that frozen request; the verified callback resumes through reads to the answer
without a second sharing submit. Unicode tool JSON no longer expands valid
4,000-character messages past the per-result bound.

Checks run for these changes: 56 Customer UI unit tests, Customer UI typecheck and
production build, five production Chromium journeys plus readiness/replica/outage/
key/assets/log checks against disposable PostgreSQL, and the four-origin native
Sales Genie -> controlled Auth360 -> controlled Google -> Auth360 -> Sales Genie
callback-to-Unicode-summary browser case. The reviewed UI-only image
sha256:7c12ee41dad650bbd9d9f89b9537b251f68258015b6b460ecdcdc3e108bc402f
was deployed with prior inventories retained offline. This did not change API,
database, keys or Google credentials.

A subsequent real return still failed at graph stage authorize. Correlated safe
API metadata identified HTTP 429 from Auth360, not a Google outage. The broker
uses the existing ten-per-minute identifier budget; graph authorization fetched
and discarded a credential before every tool fetched another. A five-email
summary regression with that exact budget reproduced the same stage/error before
the fix. Routing now checks local metadata only; actual provider operations still
obtain a fresh broker decision immediately before dispatch. The regression now
completes with six deliveries for six Google reads. No backend limits changed,
provider credentials are not cached, and a separate negative test verifies that
revocation between routing and execution denies delivery. Another verifies a
broker 429 preserves the grant, is safely classified and is not retried.

Current Python verification: all 88 tests pass (including three Chromium cases),
Ruff lint/format, ty and mypy pass. The real configured Gemini model also answered
using five synthetic Unicode emails through controlled Auth360/Google transports
with the ten-delivery budget: six broker deliveries and six provider GETs. That
uses real Gemini inference but does not establish live Gmail success.

The Python fix is running on localhost:3022. The real original unread-mail query
is preserved at the customer's required fresh sign-in. Live mailbox answer is
still pending that sign-in/consent; task 4.13 remains unchecked until verified.
No real draft or email was created or sent.


## Calendar event and subscribed holiday extension

Implemented calendar_events with validated timezone-aware windows up to 366 days,
primary/subscribed-holiday selection and exact calendar.readonly brokerage. Holiday
selection discovers subscribed Google holiday calendars and explicitly named holiday
calendars; it does not guess country-specific calendar IDs. At most three calendars
and fifty titles/dates are returned, with a 9,000-character result budget. Provider
pagination and budget limits produce explicit truncation. All-day/exclusive dates
and datetime offsets are preserved; descriptions, attendees, links and provider IDs
are excluded. Calendar Connect discloses read-only event access and Gemini sharing.

Eight focused tests cover annual/negative bounds, holiday callback-to-answer,
missing subscriptions, calendar/page truncation, event/result budgets, omitted
private fields, insufficient-scope denial and free/busy-only scope upgrade. The full
Python suite passes 96 tests including the existing three browser cases. Ruff,
ty, mypy, OpenSpec strict validation and whitespace checks pass. A real configured
Gemini invocation using a synthetic clarified conversation selected calendar_events
with holidays and the January 1, 2026 through January 1, 2027 exclusive window,
without a Gmail proposal. This is model-routing evidence, not a live Calendar read.

Task 4.14 remains pending live setup: the existing Customer Identity administrator
session expired when opening configuration, so the browser is on Administrator
sign in. No stored credential was retrieved, no scope allowlist changed and no
broader Google consent granted. The running Sales Genie process has not yet been
restarted to load this extension; deployment awaits permission setup so the user
is not sent through a known-unconfigured Connect flow. Existing Gmail runtime is
preserved. Customer Google/app consent and a live holiday answer remain unverified.


## Current-turn Calendar routing and next-week availability deployed

The user's screenshot showed a new availability request following an earlier
Gmail suggestion. Automatic mode now binds Calendar-only tools for explicit
Calendar/availability intent without email intent; mixed requests retain both
services. Free/busy now supports up to seven days within 31 days using the existing
free/busy scope. Regression coverage exercises the screenshot's prior email
suggestion, next-week request, Connect Calendar, one freeBusy call and final answer.

A configured Gemini check against the synthetic screenshot conversation exposed
another invalid-window cause: the model converted the old Unix timestamp into
2036. The prompt now provides readable current ISO date/weekday and server-computed
next-week UTC boundaries, with timezone clarification and exclusive Monday ends.
The real configured Gemini then proposed calendar_availability for November 9
through November 16, 2026 and produced a validated Connect Calendar interrupt.
This is real model-routing evidence with fixture identity, not a live Google read.

All 97 Python tests pass, including three browser cases. Ruff lint/format, ty,
mypy, strict OpenSpec validation and whitespace checks pass. Restarted the single
local Sales Genie worker with the reviewed source; localhost:3022/health/ready
returns configured. Current process is 30871, exec session 36587. Restart clears
old ephemeral chat sessions. No Docker service, Google credential, scope allowlist
or stored customer connection changed. The previously implemented event/holiday
tool is now loaded too, but live event access still requires operator read-only
scope setup and customer consent; task 4.14 remains unchecked. Availability does
not require that broader event scope. No live Google result is claimed.


## Live Calendar invalid_scope diagnosis

The live rejected authorization requests provider_scope calendar.readonly + openid.
Read-only configuration inspection confirmed both the Calendar connector required
scope list and Sales Genie confidential application provider-binding allowlist still
contain calendar.freebusy + openid only. This explains Auth360 invalid_scope before
Google consent; no Google failure is established. Administrator browser session
remains at sign-in. No configuration, credentials, grants or database rows were
modified. Customer Identity administrator sign-in is required to finish supported
configuration updates, then a fresh customer Google/application consent flow must
verify event access. Task 4.14 remains pending; the deployed tool alone does not
establish successful live Calendar event authorization.


## Live Calendar scope setup, API update and automatic answer verified

Administrator sign-in was available in Chrome (the in-app browser had a separate,
signed-out session). The native connector update initially returned conflict:
the API matched submitted scopes against the old catalog instead of saving the
editable field. Fixed that existing authorized revision-checked update to save the
validated catalog, preserving provider routing/client identity, retained-secret
behavior and atomic audit/revision changes. PostgreSQL coverage confirms successful
scope update, stale revision rejection, immutable client identity and audit. Three
provider PostgreSQL tests pass, including hosted delivery/revocation and upgrade
custody tests; adapter Clippy with all targets and warnings denied passes.

Built reviewed API image
sha256:078063e3bbce47b298fbcdeff0ff08f8af92b57967683d110fc742353c86904d.
An isolated fresh restored copy of the current database passed candidate readiness,
broker contract and preserved directory/customer/connector count checks with custody
volumes read-only. Explicit API-only pin update retained prior inventories offline
at /private/tmp/auth360-calendar-api-upgrade-f385ebc6a663, preserved schema/data/keys,
and reconciled runtime services. No migration or direct live database update was
used. Current API, Mailpit, UI and normal worker health checks pass.

Saved Calendar connector catalog revision 3 and application provider-binding
revision 2 through the signed-in native administrator forms. Both now contain
openid, calendar.freebusy and calendar.readonly. Stored Google and application
secrets were preserved. A fresh actual Sales Genie Calendar Connect request passed
Auth360 invalid_scope validation and reached customer login.

A subsequent live click exposed exact-scope reconnect being offered for the old
free/busy permission set. Backend correctly refused that permission substitution.
Hosted consent now offers reconnect only for exact matching owned scope sets;
different permissions offer Connect with requested permissions with explicit
same-account guidance. Its new test passes; all 57 Customer UI unit tests,
typecheck, production build and five production browser cases plus runtime
restart/replica/outage/key/assets/log checks pass. Reviewed UI image
sha256:495275b1c3839cb423272125dd11d819ce0b42139d34718d14d301540c0ab6cc
was deployed UI-only, retaining inventories offline at
/private/tmp/auth360-consent-ui-upgrade-5be725fe0220.

The corrected new-permission flow reached Google's actual account chooser with
calendar.readonly + openid and include_granted_scopes=false. The customer completed
Google and Auth360 consent. The browser then visibly returned to Sales Genie and
automatically answered the original 2026 Calendar events query using the connected
primary calendar. Read-only metadata confirms a separate ready read-only Calendar
connection alongside the prior free/busy connection. No private event content,
credential or OAuth transaction value is recorded here. This is live Calendar
consent/callback/answer evidence; subscribed holiday selection remains covered by
controlled Google tests and real-model routing, and no real Gmail send is claimed.
