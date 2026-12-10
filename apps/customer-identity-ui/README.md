# Customer identity UI

One independent TanStack Start SSR application contains product administrator screens,
directory-scoped customer accounts/organizations, and native hosted authentication.
It calls the customer identity API through a server-only generated client and never
accesses PostgreSQL. It does not require Auth360 platform or workforce services.

## Run locally

From the repository root:

```sh
vp install --frozen-lockfile
cp apps/customer-identity-ui/.env.example apps/customer-identity-ui/.env
# Fill in a persistent random 32-byte base64url session key and the actual origins.
# Export these settings into your shell; development startup does not load .env automatically.
vp run --filter @auth360/customer-identity-ui dev
```

Use `http://localhost:3012/admin/login` for administration and
`/identity-directories/<directory-id>/login` for customers. A bootstrap administrator
must rotate their initial password. The landing page deliberately does not enumerate
customer directories. Signup, invitations and recovery require the API's configured SMTP.

Hosted customer pages use the application's sign-in link, not the identity-service
landing page or `/admin/login`. Customer branding is non-interactive, including on
consent, recovery and error pages, so it cannot lead into deployment administration.
Titles and headings describe the customer task and trusted product name; missing
display context uses neutral wording such as **Sign in to your account** rather
than another directory's name or an administrator destination. The customer email
sign-in field is labeled **Email address or username** and accepts either supported
lookup form without email-only browser validation. Email-based signup and recovery
use **Email address**; presentation does not change the API's accepted
identifier lookup, verification or authentication policy.

Hosted sign-in, signup, recovery, proof/error and passkey pages keep their language
selector within the page header. Standard/wide consent and continuation cards use
their own card header; administrator/customer consoles and native policy review use
the console header actions. All render Accord360 UI's shared LanguageSwitcher via
Auth360's locale preference adapter. Selecting English or हिन्दी immediately saves
the preference and returns to the current route. Its native required-field messages and accessible
inline feedback follow the selected language; no credential state is hydrated.
Without JavaScript, a language submit button remains available and browser-owned
validation messages follow the browser's language. Server validation is unchanged.
Directory names and custom copy remain tenant-owned. Only the dedicated platform
login deployment sets `CUSTOMER_UI_PLATFORM_AUTHENTICATION=true`: this translates
the bootstrap default `Auth360 platform` through the catalog while preserving
renamed directories. This presentation setting grants no authority.

**Create an account**, password recovery, passkey recovery and other sign-in methods
appear only when current policy permits them. Signup and recovery return to the
same customer sign-in context. Password and recovery forms remain native and work
without JavaScript; the existing WebAuthn device prompt needs JavaScript. For lost
passkeys, follow the [passkey recovery guidance](../../docs/customer-passkeys.md#hosted-routes-and-troubleshooting).
Administrator access continues through its documented independent entry and is
enforced by the API even when customer and administrator emails match. These
presentation changes require no hostname, issuer, callback or environment change.

`API_URL` is the private runtime API address. `CUSTOMER_UI_PUBLIC_ORIGIN` is the canonical
browser origin; set the API's `CUSTOMER_AUTH_UI_ORIGIN` to exactly the same origin.
The API issuer/public origin remains unchanged. Native external callbacks use
`<UI origin>/v1/identity-directories/<directory-id>/auth/external/<provider-id>/callback`;
register that additional URI at the provider before enabling the UI flow.
Omitted callback mode preserves existing direct API clients.

## Docker

```sh
docker compose --env-file apps/customer-identity-api/.env \
  -f infra/customer/compose.yml --profile customer --profile customer-ui \
  up --build -d
```

The UI uses its own ignored `.env` (override with `CUSTOMER_UI_ENV_FILE`). The API
and database use their existing independent configuration. Published UI port defaults
to loopback `3012`; override with `CUSTOMER_UI_HOST_PORT`. API-only startup remains
`--profile customer`. Never remove the database volume to upgrade the UI.

Production needs HTTPS public origins and a trusted TLS reverse proxy. Keep the
internal API and PostgreSQL network private. The API also needs its public OAuth/OIDC
address. Keep session keys and API secrets out of build arguments and frontend variables.

## Runtime settings

| Setting | Contract |
| --- | --- |
| `API_URL` | Required HTTP(S) origin, server-only internal API address |
| `CUSTOMER_UI_PUBLIC_ORIGIN` | Required canonical HTTPS origin; explicit local mode permits loopback HTTP |
| `CUSTOMER_UI_LOCAL_MAILBOX_URL` | Optional loopback HTTP origin in local mode only; links signup/recovery acknowledgments to the development inbox |
| `CUSTOMER_UI_ENVIRONMENT` | `local` enables loopback HTTP; other values retain production security |
| `CUSTOMER_UI_PLATFORM_AUTHENTICATION` | Optional `true`/`false`, default false; localize the bootstrap default platform name only in the dedicated platform login deployment |
| `CUSTOMER_UI_SESSION_KEYS` | Required comma-separated unpadded base64url 32-byte keys, current first, at most three |
| `CUSTOMER_UI_SESSION_KEYS_FILE` | Alternative file source; cannot coexist with direct key setting |
| `CUSTOMER_UI_TELEMETRY_ENABLED` | Optional `true` or `false`, default false |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | Required full HTTP(S) `/v1/traces` endpoint when telemetry is enabled |
| `HOST`, `PORT` | Runtime listener; image defaults `0.0.0.0:3012` |

All replicas share the keyring. Old keys should be removed after the maximum session
lifetime (one hour) during rotation. At most four directory sessions are retained in
one browser; sign out of an unused directory before opening another. Administrator
cookies are separate. API revocation and current policy remain authoritative.

Hosted consent identifies the approving directory customer by their current API-owned
display name and identifier. Administrator sign-in never supplies this identity.
**Use a different account** starts a fresh customer login, retaining an unbound
authorization request's original state/PKCE context. An already bound request is
canceled before switching and must be restarted from the application; it is never
reassigned to another customer or session. A connected provider account is selected
separately and does not replace the identity of the customer giving approval.

Provider callbacks retain a verified application-consent return context on success,
cancellation and safe failures. Account-origin connections retain their account
destination. Owned reconnect-required accounts remain visible for explicit renewal;
only API-projected ready eligible accounts can be selected for application approval.

`/health/live` checks the process; `/health/ready` makes a bounded API readiness request.
The image validates configuration before opening its listener and drains requests on
termination. Traces use OTLP HTTP JSON with bounded in-memory export and no request
queries, credentials or PII. Collector failure drops telemetry without changing auth.
For customer Compose Jaeger use `http://customer-jaeger:4318/v1/traces` and enable the
`customer-observability` profile. Jaeger is not durable audit storage.

## Ownership and checks

Routes are thin. `features/admin`, `features/customer`, and `features/hosted` own
presentation; `server` owns authentication, CSRF, runtime settings and API calls.
Sensitive pages are non-hydrated server-rendered React documents. Shared visual
components never import server credentials. API-owned field contracts and the closed
operation dispatcher are generated with `python3 scripts/customer-ui-catalog.py`.
After API changes run customer contract generation first, then regenerate this catalog.

```sh
vp run customer-contracts:generate
python3 scripts/customer-ui-catalog.py
vp run --filter @auth360/customer-identity-ui typecheck
vp test run --project customer-ui
vp run --filter @auth360/customer-identity-ui build
cargo build -p customer-identity-api-server --bin customer-identity-api
uv run scripts/customer-ui-smoke.py
```

The browser harness uses production-built UI, disposable randomly named PostgreSQL
databases, SMTP sink, a controlled ES256 OIDC provider and an independent validating RP.
It defaults to local `auth360-postgres-1`/5432; override `CUSTOMER_TEST_POSTGRES_CONTAINER`
and `CUSTOMER_TEST_POSTGRES_PORT` together. It never drops customer deployment data.
See [shared validation guidance](../../.agents/skills/validate-fullstack-project/SKILL.md).

## Rollout and rollback

Deploy the compatible API first, then configure matching UI/API trusted origins and
register the hosted callback at each enabled external provider. Build and start the UI
profile and verify both health endpoints, administrator login and a directory login.
Keep SMTP configured for invitations, verification and recovery; readiness alone does
not prove mail delivery. Existing direct API federation clients retain their callback.

Retain the previous UI image tag and keyring. Roll back by selecting that image and
recreating only `customer-ui`; preserve the customer database volume and API issuer.
If removing hosted UI entirely, restore the previous `CUSTOMER_AUTH_UI_ORIGIN` and
provider registrations as part of the same rollout. In-flight hosted transactions
are short-lived and fail closed if their trusted callback changes.

For trace verification with an existing local Jaeger:

```sh
CUSTOMER_UI_TEST_TRACE_ENDPOINT=http://127.0.0.1:4318/v1/traces \
CUSTOMER_UI_TEST_JAEGER_URL=http://127.0.0.1:16686 \
uv run scripts/customer-ui-smoke.py
```

The harness also checks a fresh UI process accepts an existing sealed session,
collector outage, API outage/recovery, missing production keys, and sensitive-value
absence from logs and browser assets. External provider interoperability is verified
with the controlled OIDC fixture; tenant-specific vendor configuration still needs
an operator smoke test before production rollout.

Native login marks the email/account as `autocomplete="username"` and the password
as `autocomplete="current-password"` so browser-managed saved credentials can fill
both. Signup retains new-password semantics. Auth360 never retrieves a stored
password for display. Email identifier lookup already trims and lowercases input;
passwords and provider subject identifiers remain exact.

## Management console

Open `/admin/identity-directories` after administrator login. Use **Create directory**
or select a row to enter its workspace. The overview shows current registration
policy, API-reported protocol readiness, setup links and permitted recent activity.
**Open customer login** opens the selected directory's separate end-user login.

The directory sidebar groups Customers, Organizations, Applications, Authentication,
Authorization, Security and Settings. Resource detail pages expose their related
members, scopes or assignments. **Register application** and provider configuration
use full-page forms; shorter edits and lifecycle confirmations use focused dialogs.
Search is explicitly limited to the current bounded page. Use pagination to browse
additional results. Account/security and appearance are at the bottom of navigation;
on mobile use **Open navigation**.

Presentation lives in `packages/identity-core-ui` and
`packages/customer-identity-console`. This app owns sessions, CSRF, native sensitive
handlers and generated API transport. The future managed platform can reuse the
presentation with explicit authorized deployment context; platform provisioning,
billing and platform-to-deployment login are not implemented by this UI.

CSS filenames include a build fingerprint shared by server and client output, so
immutable browser caches cannot retain stale styles at a reused asset URL. Include
both presentation packages when building the UI Docker image.

## Complete local observability

Use the optional [customer observability overlay](../../infra/customer/observability/README.md) for Collector, Jaeger, Prometheus, Loki and provisioned Grafana. It collects correlated API/UI logs and traces, native API metrics and span-derived UI metrics without changing identity credentials. The guide includes startup and executable end-to-end verification.

### Test customer and organization authentication

Open a directory's **Overview**, then expand **Customer and organization test
guide** under **Test your authentication experience**. The guide reflects the
current registration policy and links to management screens your account can
access. Copy the customer login link into a private browser window to test with
a separate customer identity.

Follow the guide through customer activation/sign-in, organization invitations
and membership, and sign-in from your registered application. For
organization-bound application sign-in, verify both a member's success and a
non-member's denial. Customer login, organization membership and application
authorization are distinct checks. The guide describes expected outcomes; it
does not run tests or provision accounts automatically.

### Connect an identity provider

1. Open **Identity providers → Add identity provider**. Choose Google, Microsoft,
   or OIDC and follow the provider-specific instructions. Obtain the upstream
   client ID and client secret; use the exact supported issuer URL.
2. Create the provider. The console opens its setup page; the provider starts
   disabled.
3. Copy the callback URL into the upstream application's web redirect URI list.
   This is the **hosted UI** callback. The API's configured hosted UI origin must
   match the UI's public origin. Direct API integrations use their own callback.
4. Choose **Add client secret**, paste the upstream secret in the native secure
   form, and save. For Microsoft use the secret value, not its identifier.
   The UI returns to provider setup and displays only whether a secret is saved.
5. Choose **Configure identity provider**, set **Enabled** to Yes, then test from
   customer login in a separate browser session. Current signup policy applies.
   Stored configuration does not certify a successful upstream connection.

Official setup references: [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)
and [Microsoft app registration](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app).
Microsoft issuers in this implementation require an explicit tenant UUID.

The sidebar provides a **Dark mode** toggle and separate **Accent** selector.
Changes persist and return to the current console page. Directory selection
retains full-page navigation to keep identity contexts isolated. Both native
authentication documents and console pages include the product favicon;
console tab titles identify the screen and selected directory.

Password and secret inputs include show/hide eye controls, masked by default. Credential documents remain non-hydrated and work without JavaScript. Only documents containing secret inputs include the shared, value-blind visibility script, authorized by its exact CSP hash. No React runtime or credential values are embedded in that enhancement. The eye button controls only its own field and resets to masked when the document is shown again.

### External sign-in troubleshooting

An enabled provider does not override directory signup policy. First-time Google/OIDC
registration requires **Open signup** and a verified provider email. For Closed or
Invitation only directories, customers must first access their existing account and
link the provider from **Linked identities**. Matching emails never automatically link
accounts. Change signup policy explicitly in Directory settings only when new registration
is intended.

Callback failures show fixed safe messages on native login for cancellation, invalid or
expired attempts, rejected sign-in and temporary service failures. Start a fresh attempt;
callbacks are single-use. Raw provider errors, state, tokens and account-existence details
are never displayed. Operator logs retain only the callback failure event and HTTP status.

### Customer workspace

After direct customer login, **My profile** opens the self-service workspace. The sidebar
keeps **Organizations**, **Linked identities**, **Security** and **Sessions** available
on every customer screen. Profile editing and organization management use the shared
console dialogs; organization tabs and actions follow the current member's API role.
Creating an organization still requires the directory's organization-creation policy.
Technical IDs/revisions are secondary support details. Sessions display UTC timestamps
and explicit revocation state, without inventing device or location data.

The sidebar's Appearance controls persist the actual light/dark mode and accent in the
customer session context. Native password, linking/unlinking and sign-out flows retain
their credential protections. Customer navigation never grants administrator access.

If invitations report that email delivery is not configured, the operator must configure
`CUSTOMER_MAIL_TRANSPORT`, SMTP settings and the delivery encryption key as described in
[the API setup](../customer-identity-api/README.md). Restarting or retrying does not replace
that configuration. Do not retry a potentially submitted invitation without checking its status.

Eligible Google providers use the official locally hosted Google sign-in button artwork,
selected by the API’s public provider kind. Login remains a native CSRF-protected POST
with the existing external authorization flow; no Google browser SDK is loaded.
Asset provenance is in `public/providers/README.md`.

Hosted signup uses plain-language registration copy and offers the same eligible external
providers as login. Closed and invitation-only directories do not expose a signup form.
The approved Google button retains its Sign in with Google artwork on both pages; the
existing authentication flow creates a new account only when policy permits enrollment.

Customer organization creation is offered only when directory options explicitly permit it.
Otherwise the organization list explains invitation-based access. List filters apply only
to loaded results and are hidden on empty lists. API authorization still enforces policy.

Scope catalog stays in the directory Authorization navigation on all pages for administrators
with the required permission, including when the catalog itself is open.

The admin Protocol readiness panel combines discovery with authorized key/application
inventories. It explains missing setup, links to permitted setup screens, and distinguishes
registered metadata from actual issuance readiness. Partial inventories and unavailable or
forbidden checks are never treated as proof of missing configuration.

The app and [identity-core-ui](../../packages/identity-core-ui/README.md) have
shadcn monorepo configuration. Shared controls, semantic themes and palette
definitions belong in that library; customer workflows remain in
customer-identity-console and request/session handling remains in this app.

## Provider authorization and guided agent setup

Agents are first-class registrations of confidential backends. Create a connected app with its
provider endpoints, write-only client secret and exact provider scope catalog. Google Calendar,
Gmail, Salesforce and custom OAuth services use the same authorization boundary. No resource
server, action definition or local scope alias is created.

Choose **Agents → Create agent**, enter exact backend callbacks and select provider permissions
for each service. Auth360 atomically creates a confidential authorization-code client with S256
PKCE, a one-time secret and provider allowances. Keep the secret in the trusted backend. Assign
customers/groups to the application; each customer separately connects a provider account and
approves that application's exact scopes and expiry. Registration grants no customer access.

For an existing eligible confidential application, choose **Agents → Register existing agent**
and supply its application ID and exact provider allowances. This preserves the application's
callback URLs and credentials instead of creating another application.

Customer **Connections** manages provider custody; **Agent access** manages per-application
approvals. Auth360 returns provider access tokens only to the authenticated matching backend;
refresh tokens remain encrypted in Auth360. Applications implement provider APIs and tools.
Revocation blocks future delivery; already delivered bearer tokens follow provider expiry and
revocation semantics. There are no Auth360-enforced budgets for downstream API calls.

See the [provider authorization guide](../../docs/customer-provider-authorization.md) for the
broker request/response contract, provider setup, limitations and breaking upgrade procedure.
The old Node demo is incompatible; its Python Sales Genie replacement is a separate change.

## Same-host managed product routing

Managed UIs use `/customer-identity/<deployment-id>` on the platform origin.
Set UI `CUSTOMER_UI_BASE_PATH` and API `CUSTOMER_AUTH_UI_BASE_PATH` to the same
validated mount, keeping both public-origin settings origin-only. Standalone
deployments leave those paths empty. See the [gateway and migration procedure](../../infra/platform/README.md#same-host-managed-product-routing)
for cookie isolation, runtime asset materialization, existing provider callbacks
and data-preserving image-pin updates.

Hosted consent uses a responsive Auth360 card with readable standard permissions and native expandable request details. Unknown scopes remain visible. Allow access and Cancel preserve native POST/CSRF semantics; agent disclosures stay visible and consent requires no JavaScript.

Hosted authorization accepts `prompt=login` to show login options even when a
Customer Identity browser session exists. It clears only that directory's browser
cookie; administrator and other directory sessions are unaffected. This does not
log the user out of an external provider. Native error pages apply the same
appearance and route-prefix handling as successful hosted pages.

Existing provider accounts expose **Reconnect** in native application consent and
the customer connection list. This passes the owned connection selector through
the existing generation-bound reconnect API, preserving exact requested scopes
and the protected return to consent. Use the separately labeled new-account
action for another provider account. Reconnect replaces credentials for the same
verified account and invalidates earlier application approvals; new consent is
required before the application can use the new generation.

The Connections page presents a single responsive service list. Account IDs and
permissions/disconnect links are available in expandable Manage account details;
Connect and Reconnect remain native forms. Owned connections for disabled
services remain visible for management, and pagination is retained.

When requested provider permissions differ from a saved connection, native consent
offers **Connect with requested permissions** and permits the same provider account.
Renewal is offered only for matching scope sets; the API's exact-scope reconnect
rule remains enforced. Newly requested access still requires provider and application
consent, independently of administrator scope catalog maintenance.

Account-origin Connect requires recent customer authentication. If the API returns
401, native UI directs the customer to sign in and returns to the same directory's
Connections page using a short-lived browser-bound sealed return. The customer then
selects Connect again. No provider POST is replayed after a possible identity change;
application-bound consent sessions are not substituted through this path.

Connections counts distinct provider accounts within each service. Multiple
permission sets for one account appear together, with one account Reconnect control and separate
permissions/disconnect controls. Calendar availability and Calendar
events remain independent consent records; grouping changes presentation only.

Account reconnect resolves owned grant selectors on the server and renews active
grants one at a time, preserving their exact scopes. Its bounded sealed continuation
is tied to the browser, session and original provider subject; failures/cancellation
stop it and disconnected grants stay disconnected. Provider-returned account emails
are display metadata, never substitutes for provider subjects. Old Google accounts
may first ask for identity-only email confirmation; those credentials are discarded
and never replace the business tokens or create application approvals.


### Conditional authentication and agent delegation consent

Provider consent reuses an eligible recent directory customer session. The API
projects authentication eligibility before binding; required fresh login preserves
only an unbound browser/directory request. Stale bound attempts cannot switch
sessions and return a fixed application retry outcome. See the
[provider authorization guide](../../docs/customer-provider-authorization.md#session-reuse-registered-duration-and-saved-connections).

Agent consent uses a two-column desktop layout stacked on mobile, with the
API-verified agent, customer, provider email, readable permissions, configured
duration and retained-connection disclosure. Essential custody/model-sharing and
already-issued-access limits remain visible; raw protocol details are expandable.
The customer only accepts or declines. The developer sets duration on provider
registration, and both the summary and Allow button use that frozen value.
Native forms work without JavaScript and never hydrate credentials.

Customer **Access history** is an owner-only native page with server-side filters
and pagination. Directory audit viewers have a separate authorized history route.
The history contains authority/credential-delivery outcomes, not mailbox content
or proof that the agent executed an external action. Schema 36 adds registered
duration and safe audit metadata; deploy a compatible API/UI pair without
resetting data, changing custody keys or running a schema-35 binary on the new database.

## Connected app configuration navigation

Connected apps uses fixed provider names and local artwork, with distinct OAuth
credential configurations nested below each provider. Application and agent details
show configured service permissions/duration and links to each other; provider
configuration details show their associated agents. Source API permissions remain
authoritative and missing/forbidden metadata is not shown as an empty configuration.
Provider identity remains fixed. Administrators name each credential configuration
independently; its existing immutable ID is shown as a copyable configuration key.
The compact provider overview links to dedicated provider configuration pages in
the dashboard; configurations never expand underneath the overview cards.

The provider overview uses searchable rows and explicit View configurations links.
Dedicated provider pages search all authorized configurations by label/key through
the API, show active/reset/empty states and preserve search during keyset pagination.
Provider counts cover the complete catalog. Search is a native GET form, with
progressive automatic submission while JavaScript is available; changing the query
resets the cursor. Provider identity and credential configuration remain separate.

The overview now reads persisted Connected app summaries from the API rather than
constructing entities from the artwork registry. Links use the saved parent key at
`connectors/apps/<connected-app-id>`; old kind-based provider routes still resolve.
Individual OAuth configuration keys, details and callback URLs remain unchanged.
The UI artwork registry chooses icons only. Paired schema-37 API/UI deployment is
required for this parent-model extension; older schema-36 API images cannot be used
on the migrated database.

OAuth configuration forms suggest scopes from fixed public Google Discovery and
Salesforce OIDC metadata endpoints. Suggestions are cached and fetched without
credentials, with bounded requests; unavailable metadata falls back to known
suggestions. Custom OAuth remains manual-only. Native checkboxes and the
Additional scopes field preserve saved selections, including custom values.
Published scopes are suggestions, not proof of client enablement or customer
consent. Saving a catalog does not grant an agent or customer more access.

## Passkeys

The native hosted UI supports password-free signup, enrollment for existing
password/external accounts, passkey login, backup/management and saved-code-plus-
email recovery. Open **Account → Security → Passkeys** to manage authenticators.
Only ceremony pages run a small fixed CSP-hashed WebAuthn controller; credential
and recovery forms remain non-hydrated server forms. Configure the API's exact
RP/origin pair, deploy compatible API/UI releases and preview directory/application
policy before enabling it. See [setup, recovery and troubleshooting](../../docs/customer-passkeys.md).

Production-browser checks use virtual authenticators in
`uv run scripts/customer-ui-smoke.py`; the harness creates/drops random fixture
databases only. `CUSTOMER_TEST_POSTGRES_CONTAINER`, `CUSTOMER_TEST_POSTGRES_PORT`
and optional `CUSTOMER_TEST_POSTGRES_PASSWORD` select an explicit test server.
`CUSTOMER_UI_TEST_GREP=passkeys` runs the focused browser journeys.


### Administrator authentication methods

For a selected directory, open **Authentication → Authentication methods** in the
sidebar (`/admin/identity-directories/<id>/authentication-methods`, beneath the
managed mount when deployed). This dedicated page owns Passwords and Passkeys
controls, with separate **Allow passkeys** and **Require passkeys**. Directory
settings and Identity providers link to it. External provider configuration stays
on its existing page; no unsupported-method placeholders are shown.

Changes use current directory permissions and native safety preview/apply with
revision and lockout checks. Hosted signup/login use API-owned effective methods;
the backend also enforces disabled methods. Schema 39 defaults password allowance
to enabled and preserves existing credentials/settings. See the
[method policy and deployment guide](../../docs/customer-passkeys.md#directory-authentication-methods).

Set `CUSTOMER_UI_TEST_GATEWAY=1` when running the fixture smoke runner to test the
real gateway with a random deployment mount. It exercises isolated test databases
and temporary listeners, terminates them afterward, and never uses the main
customer database as a fixture. Focus with `CUSTOMER_UI_TEST_GREP='authentication methods|existing password account'`.


Authentication policy review is a native non-hydrated admin-shell document.
Current/Proposed rows highlight changes, impact and blockers are separate, and
reviewed fields (including directory/application scope and revision) are hidden
from editing. Directory review has no client selector; Back to edit retains the
validated boolean draft. A mounted browser regression disables previously allowed
passkeys, checks the exact proposal through edit/review/apply and confirms that
hosted options disappear only after a successful save.


Blocked method preview names authorized same-directory application dependencies
and links directly to their **Application authentication** section. The disabled
Apply action explains the blocker. Application requirements use the existing
scoped safety preview, clients.read/write permissions and current app revision.
Saved cards and Current values are persisted state; query/form choices remain
explicitly unsaved drafts until a successful Apply. Preview and Back to edit do
not save either directory or application policy.

## Display language

The maintained UI supports English and हिन्दी. The language control saves a display preference; otherwise supported browser language preferences apply. Authentication routes and user data remain unchanged. See [localization guidance](../../packages/auth360-ui-localization/README.md) for catalog and verification details.

## Interrupted administrator setup

The platform’s native initial password handoff links to that server’s administrator
sign-in and **Recover administrator access**, using the authorized deployment’s
persisted `ui_origin` and `ui_base_path` (including local Compose mounts). With a
saved password, sign in and complete any required rotation. An unavailable handoff
is never redisplayed or regenerated over an initialized server.

Recovery uses the independent `/admin/recovery` native form and the product
administrator email address. An eligible active administrator can use its one-time
email proof even before initial rotation. Completion sets a fresh password, satisfies
rotation, revokes old sessions and proofs, and requires a separate sign-in.
Responses do not disclose account existence; platform membership grants no product
session or reset authority. Mail delivery must be configured and the intended
administrator must control the inbox. Otherwise contact that server’s operator for
the [offline recovery procedure](../customer-identity-api/README.md#offline-administrator-recovery),
with identity verification outside platform workspace membership.
