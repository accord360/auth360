# Sales Genie

A separate customer web chat using Python 3.13, uv, FastAPI/Jinja, LangGraph,
LangChain and Google Gemini. Auth360 owns customer login, connected-service
consent and provider authorization. This application owns the Google API tools.
It does not depend on platform management sessions or an Auth360 action executor.

## Prerequisite and setup

Run a Customer Identity installation with the accepted
[provider broker contract](../../../docs/customer-provider-authorization.md).
An older deployment exposing action-based connectors is incompatible; upgrade
using the product's documented backup/upgrade procedure before testing. This
example never upgrades, bootstraps or resets a Customer Identity installation.

In the Customer Identity console, configure an active directory, signing key,
customer login, and a confidential backend application assigned to that customer.
Register the exact callback `http://localhost:3022/callback`. Permit authorization
code and refresh flows with S256 PKCE, login scopes `openid profile email`, and
the directory's `/provider-authorizations` audience. These are customer identities;
a console administrator is not automatically an application customer.

Configure separate Google Calendar and Gmail connectors. Register a Sales Genie
agent linked to the confidential application, with each connector and its allowed
provider scopes, or use guided agent registration to create that application.
Registration does not grant customer consent. Configure confidential-backend
provider bindings for the application. Store Google OAuth client credentials in
Auth360, register its exact connector callback in Google, and add the dedicated
Google test user if the consent screen is in testing. Allow these real scopes:

| Service | Provider permissions |
| --- | --- |
| Calendar availability | `openid`, `https://www.googleapis.com/auth/calendar.freebusy` |
| Calendar events/holidays | `openid`, `https://www.googleapis.com/auth/calendar.readonly` |
| Gmail read | `openid`, `https://www.googleapis.com/auth/gmail.readonly` |
| Gmail draft/send | Above, plus `https://www.googleapis.com/auth/gmail.compose` |

Google's compose permission permits **both** drafting and sending. Sales Genie
requires a separate confirmation for each operation; it invents no extra Auth360
scope. Auth360 retains Google refresh credentials. Only the confidential backend
receives provider access tokens, immediately before a tool call.

From this directory:

```sh
uv python install 3.13
uv sync --frozen --all-packages --all-groups
cp .env.example .env
chmod 600 .env
# Edit .env with the directory, application and connector IDs and private credentials.
uv run sales-genie
```

This package belongs to the repository's uv workspace. Dependencies and editable
imports are installed in the root `.venv`, using the single root `uv.lock`.
Select that interpreter in your editor, including when opening the repository
instead of this directory. Root setup is described in the
[Python workspace guide](../../../README.md#python-workspace).

The `sales-genie` console script starts both the API and server-rendered client on
port 3022; there is no separate frontend development server. From the repository
root use `uv run --directory apps/examples/sales-genie sales-genie` so the member's
private `.env` and relative journal paths are used. `python -m sales_genie` remains
an equivalent entry point.

Open `http://localhost:3022`. Set a currently available tool-capable
`SALES_GENIE_GEMINI_MODEL` and a separate `SALES_GENIE_GEMINI_API_KEY`; the
[LangChain integration](https://docs.langchain.com/oss/python/integrations/chat/google_generative_ai)
documents supported model usage. Missing model configuration gives readiness 503
and a truthful setup message, never a fake agent. Readiness means configured,
not that a live provider/model call succeeded. Loopback HTTP requires
`SALES_GENIE_ENVIRONMENT=local`; production endpoints require HTTPS.

## Configuration and secrets

Pydantic Settings validates `.env`, environment and mounted files. Environment
values override `.env`, which overrides secret files. Container secret filenames
are `/run/secrets/SALES_GENIE_CLIENT_SECRET` and
`/run/secrets/SALES_GENIE_GEMINI_API_KEY`. Do not also place those values in
container environment variables. For local Compose file mounts, keep the host
secret directory mode 0700 and make only the mounted files readable by container
UID 65532 (for example 0444 inside that private directory); Compose bind-backed
secrets do not reliably remap file ownership. Never commit that directory.
`SecretStr` fields are excluded from settings
repr/serialization; errors identify settings without echoing inputs. Keep `.env`
private and untracked. No Google refresh token or Google OAuth client secret
belongs in this application. Never paste credentials into chat.

`SALES_GENIE_ISSUER` is the exact public directory issuer;
`SALES_GENIE_API_URL` optionally selects its trusted private backend origin.
OAuth metadata cannot redirect backend requests to arbitrary destinations.
`SALES_GENIE_PUBLIC_ORIGIN` must match the actual browser origin.
`SALES_GENIE_AUTH_UI_ORIGIN` allows the native login form's redirect to a
separate, explicitly trusted Auth360 hosted UI origin (for the managed local
installation, `http://localhost:3000`). It defaults to the issuer origin. This
setting permits browser navigation only; it does not change backend endpoints.
Set `SALES_GENIE_SIGNUP_URL` to this directory's exact hosted `/signup` URL on
that trusted UI origin to show **Sign up** on the Sales Genie landing page.
For managed installations include the `/customer-identity/<deployment-id>` prefix.
Auth360 owns registration, email verification and passwords. Enable open verified
signup in this directory and choose verified-directory-member application admission
if newly verified customers should sign in without manual assignment. Otherwise
retain assigned-only admission and assign each new customer explicitly.
The API client uses bounded requests with no redirects, ambient proxy credentials or write
retries. Access logs are disabled because callback URLs contain one-use codes.
LangSmith tracing is disabled around graph runs, including tool calls.

## Using the agent

Sign in through Auth360 and type a request in the chat. Automatic tool selection
recognizes Calendar and Gmail tasks and shows the matching Connect button when
access is missing. A read-only task cannot escalate to drafting or sending based
on email/tool content. The Gmail Connect form explicitly discloses that selected
bounded email content will reach Gemini for this request; submitting that form
approves that sharing for the frozen task. The verified callback resumes and
answers without another sharing submit. Already-connected requests use a separate
per-request sharing step. Email text remains untrusted.
No attachments, external links or HTML execute.

Missing service access pauses the frozen task and displays **Connect Gmail** or
**Connect Calendar**. Auth360 coordinates Google's consent, then the verified
callback resumes that current task once. Cancel before changing a pending task.
Connect reuses a sufficiently recent Auth360 customer session. Auth360 checks
freshness before binding consent and asks for sign-in only when necessary.
If a bound attempt becomes stale, Sales Genie permits one fresh authentication
attempt with new state/PKCE within the original task deadline, retaining the
question and request-specific sharing approval. The returning customer must
still match the chat session. If an old consent page has already failed, return to chat, cancel the
pending request and start Connect again; refreshing an old form cannot renew it.
If app approval succeeds but Auth360 reports that the saved provider credentials
need renewal, chat offers **Renew Gmail/Calendar** and keeps the original task.
Complete the saved-account reconnect in Auth360 and Google consent. One such
provider renewal is allowed per service after the initial approval; repeated
failure stops with a broker-specific message. Unknown refresh credentials are
never retried and no Google API rejection is claimed before a provider call.

A request expires after ten minutes. Calendar availability checks primary free/busy
for at most seven days within the next 31 days. Event lookup supports timezone-aware
windows of up to 366 days, including past dates, in the primary calendar or up to
three subscribed holiday calendars. It returns at most 50 event titles/dates and
labels partial results. Holiday lookup uses calendars already subscribed in Google;
it does not assume your country or invent missing subscriptions. Descriptions,
attendees, attachments and links are excluded from model results.

For event lookup, add `https://www.googleapis.com/auth/calendar.readonly` to the
Calendar connector allowed/default scopes, the agent connector scopes and the
confidential application provider binding allowlist. Retain existing free/busy
permission for availability. A free/busy-only connection must reconnect through
Google for the new read-only scope, then approve the application in Auth360.
Auth360 still owns refresh credentials. No Calendar write permission is requested.

Search returns at most five message IDs;
reading supplies at most 4,000 characters per message to the model.
Graph routing checks local grant metadata without requesting an unused provider
token. Each actual Google operation obtains one fresh broker decision immediately
before dispatch, retaining server-side revocation and scope checks. A five-message
summary requires six credential deliveries (search plus five reads), fitting the
broker's ten-per-minute identifier limit. Rate limiting preserves the connection
and is reported as an Auth360 limit rather than a Google outage; it never triggers
reconnection or automatic write retries.

Draft and send display the exact Google account, To/Cc/Bcc, subject and plain-text
body. Confirming a draft never confirms a send. Cancel and submit a new request
to edit. A private SQLite journal admits each approved operation once, records
intent before network I/O and preserves uncertain writes across restart. It
stores opaque IDs/hashes/status, not email bodies or credentials. A timeout or
crash may follow a successful Gmail write: inspect your mailbox before explicitly
acknowledging uncertainty and making a new reviewed decision. This is not an
exactly-once delivery guarantee.

One worker/process only: sessions, tokens and graph checkpoints are ephemeral.
Logout/restart invalidates pending work; only the journal survives. Keep its
private directory/volume persistent, writable by UID 65532 in containers.
Revocation blocks new broker delivery; an already delivered Google access token
may survive until provider expiry. Calls already dispatched may still finish.

## Checks and live rehearsal

```sh
uv sync --frozen --all-packages --all-groups
uv run playwright install chromium
uv run pytest
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts
uv run mypy src
uv run ty check src
```

Tests inject controlled Auth360, Google and scripted model fixtures into the same
production graph. Production has no fixture/model fallback configuration.
Fixture results are not evidence of real Gemini, Google consent or email delivery.
For live acceptance use a dedicated test mailbox, request a small Calendar window,
connect on demand, search/read one test message, create a reviewed draft, and
confirm an exact test recipient/subject/body with the operator before any send.
Then revoke access in Auth360 and verify a later operation requests reconnection.
Do not retry an uncertain send. Record model ID, configuration prerequisite and
observations without credentials or email content in verification notes.

The optional [demo Compose overlay](../../../infra/customer/demo.compose.yml)
can target an independent external Customer Identity deployment. It never repins
product images or requires the platform. See its environment variables and secret
file paths. Build from repository root:

```sh
docker build -f apps/examples/sales-genie/Dockerfile -t auth360-sales-genie .
```

After building the image, run `uv run python scripts/verify-container.py` from this
directory to check disposable non-root startup, mounted secrets, packaged HTML/CSS,
readiness and safe missing-configuration failure. The script makes no provider/model
calls and cleans up its container and fixture files.

## Connection succeeded but a task failed

After provider connection and the request's email-sharing approval, Sales Genie
resumes the original task and answers without another chat message. Google API,
Workspace-policy and rate/quota errors retain valid connections and display a
specific failure; repeating consent does not resolve those failures. An account
or scope rejection after a completed connection attempt stops that request instead
of repeating Connect. See [Google error categories](https://developers.google.com/workspace/gmail/api/guides/handle-errors).
Only fixed error categories and HTTP status are logged, never upstream messages,
tokens, URLs or email contents.


## Approval duration and retained connections

Configure each agent provider binding's `authorization_duration_seconds` through
authorized Auth360 management, for example 600 seconds for ten minutes. Guided
agent setup defaults to ten minutes. There is no customer-selected duration or
public OAuth query override. The API caps configured duration at 24 hours and
refuses approval that cannot fit the remaining customer session; existing one-hour
bindings may need shortening before using this version with one-hour sessions.
The native button states the frozen registered period. Each application approval
has a deadline separate from the saved provider connection: Auth360 retains the
encrypted renewal credential until disconnect/provider termination, but an expired
approval cannot obtain new access. Already issued provider tokens follow provider
expiry/revocation. Review consent, credential-delivery and revocation metadata in
the customer's Access history; this does not report downstream tool actions.

### Combined service permission profiles

Connect explicitly requests one complete configured permission profile for the
service. Defaults are Calendar availability plus event reading, and Gmail reading
plus composing. Auth360's agent consent shows that full profile; broker delivery
still requires matching actual token permissions. Per-operation email sharing and
mutation reviews remain separate.

Developers can set `SALES_GENIE_CALENDAR_PROVIDER_SCOPES` and
`SALES_GENIE_GMAIL_PROVIDER_SCOPES` as JSON arrays of exact provider scope strings,
including `openid`, to match the application's configured binding allowance. This
supports deliberately narrow deployments. Unsupported operations fail rather than
silently widening the configured profile. Adding email identity scopes requires
matching provider catalog and application allowance configuration; it is not inferred
from the Auth360 customer's email. Restarting this example replaces in-memory app
sessions but retains Auth360 provider custody and the operation journal.

## Optional Salesforce connection check

Set both `SALES_GENIE_SALESFORCE_CONNECTOR_ID` and `SALES_GENIE_SALESFORCE_ORIGIN`
in the private example environment. The origin must be the same HTTPS Salesforce
My Domain used by the Auth360 OAuth configuration; no path or arbitrary URL is
accepted. Leave both absent to retain the Calendar/Gmail-only setup.

Through the authorized Customer Identity console, configure the Salesforce scope
catalog and Sales Genie Agent allowance as exactly `id openid refresh_token`,
with an approval duration such as 600 seconds. Salesforce documents `id` and
`profile` as synonymous, but reports `id` on the token: use the actual spelling
for the exact broker allowance. Changing the scope catalog uses the current
revision and invalidates stale approvals; it does not erase saved credentials.
Keep existing credentials and callback URLs. Do not enable the broad `api` scope
for this check. Customers must separately approve agent access.

After restarting the example, ask **“Check my Salesforce connection.”** Missing
authority presents Connect Salesforce, and verified consent returns to the same
request once. The server reads only the configured `/services/oauth2/userinfo`
endpoint and displays the validated account, name and organization ID. These
profile details are rendered directly, not sent to Gemini, including on later
chat turns and after recovery. This basic check also works without Gemini credentials;
ordinary model tasks still need the configured model. This checks the approved identity connection, not CRM queries, leads,
contacts, opportunities or writes. Unsupported CRM requests explain that limit.

Each read obtains a fresh broker decision. Revocation/expiry prevents dispatch,
and provider failures leave the composer usable without claiming success or
repeatedly connecting. Auth360 retains refresh credentials; Sales Genie receives
only the current access token. Never put access tokens in chat, logs or screenshots.
See [Salesforce UserInfo](https://help.salesforce.com/s/articleView?id=sf.remoteaccess_using_userinfo_endpoint.htm&language=en_US&type=5)
and the shared [provider authorization guide](../../../docs/customer-provider-authorization.md).

### Customer passkeys

The hosted Customer Identity login can offer passkeys without changing Sales
Genie's authorization-code/PKCE, state, nonce or organization context. Enable
passkeys on a separate disposable test directory before testing both new
password-free accounts and existing-account enrollment. An application passkey
requirement checks Auth360's current session evidence; it does not widen Sales
Genie's assignments, scopes or connected-provider consent. Complete enrollment
and recovery on the identity service; recovery returns to a fresh passkey sign-in
before resuming a still-valid authorization request. See the
[passkey setup/recovery guide](../../../docs/customer-passkeys.md). This feature
change does not modify an existing Sales Genie deployment or its saved data.

## Kubernetes private transport

The [k0s deployment guide](../../../infra/kubernetes/README.md) prepares a separate single-replica runtime and retained operation journal. `SALES_GENIE_API_TRANSPORT=kubernetes` explicitly permits only `http://ci-<deployment UUID>-api.auth360-managed.svc:3002` (also `.svc.cluster.local`), and binds that UUID to the configured public issuer host. Public issuer/UI/callbacks remain HTTPS. The default transport retains HTTPS production validation and explicit loopback-only local mode. Restart requires fresh sign-in; journal persistence does not replay pending session work. The review manifest stays at zero replicas until independent application/connector credentials are supplied.
