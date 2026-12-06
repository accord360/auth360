# Customer identity API

Independent Rust executable (`customer-identity-api`, Cargo package
`customer-identity-api-server`) with directory administration, customer accounts,
organizations, application authorization, OAuth/OIDC, external OIDC login and
method-aware sessions. SMTP delivery, cleanup, OpenTelemetry and self-hosted
Scalar are included. The 157 business operations are listed in the
[operation inventory](../../docs/customer-identity-api.md); health adds two routes.

Product administrators and application identities are separate. This deployment
has its own database, credentials and signing custody and does not require the
Auth360 platform or workforce backend. It does not adopt legacy accounts/tables.
The production hosted UI is the separate [customer-identity-ui](../customer-identity-ui/README.md) application. The native-form browser fixture
in this package verifies the integration contract and is **not a production UI**.
See the [library boundaries](../../packages/customer-identity/README.md) and
[target design](../../docs/design/identity-products-and-control-plane.md).

## Local startup

Use a **fresh dedicated PostgreSQL database**, never the existing Auth360 database.
A PostgreSQL server may be shared but database credentials and data ownership are
independent. The configured role needs migration DDL permissions. Migrations
operate in the public schema, are embedded/rebuilt with the adapter, and run under
startup locking. Existing unrelated public tables/views are rejected. This guard
prevents accidental adoption, not malicious changes by a database owner.

Create the dedicated database and role through your normal PostgreSQL tooling,
then set the variables in [.env.example](.env.example) explicitly in your shell.
This executable does not automatically load an .env file or fall back to DATABASE_URL.

```sh
export CUSTOMER_DATABASE_URL='postgres://customer:replace-me@127.0.0.1:5432/customer_identity'
export CUSTOMER_ENVIRONMENT=local
export CUSTOMER_PUBLIC_ORIGIN=http://127.0.0.1:3003
# Generate once and retain securely across restarts; do not regenerate on each run.
export CUSTOMER_ADMIN_SESSION_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export CUSTOMER_USER_SESSION_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
cargo run --locked -p customer-identity-api-server --bin customer-identity-api
curl --fail http://127.0.0.1:3003/health/live
curl --fail http://127.0.0.1:3003/health/ready
```

| Setting | Default and contract |
| --- | --- |
| CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER | Optional initial administrator email; requires password verifier together; accepts exclusive `_FILE` source |
| CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER | Exact Argon2id v19 PHC (`m=19456,t=2,p=1`, 16-byte salt, 32-byte output); accepts exclusive `_FILE` source |
| CUSTOMER_ADMIN_SESSION_KEY / CUSTOMER_USER_SESSION_KEY | Required for the running API; distinct unpadded base64url 32-byte keys, each accepting an exclusive `_FILE` source |
| CUSTOMER_PUBLIC_ORIGIN | Required canonical HTTPS origin; persisted on first business startup; later origin drift is rejected |
| CUSTOMER_ENVIRONMENT | Set `local` explicitly to permit HTTP on a loopback public origin |
| CUSTOMER_TRUSTED_PROXIES | Optional comma-separated IP addresses (maximum 16); forwarding headers from other socket peers cannot set the limiter source |
| CUSTOMER_DATABASE_URL | Required PostgreSQL URL; never logged; configure PostgreSQL TLS explicitly for remote deployments |
| CUSTOMER_BIND_ADDRESS | 127.0.0.1:3003; valid socket address |
| CUSTOMER_DB_MAX_CONNECTIONS | 10; 1–100 |
| CUSTOMER_DB_TIMEOUT_SECONDS | 5; 1–30; bounds acquisition and complete readiness query |
| CUSTOMER_TELEMETRY_ENABLED | false; true enables OTLP export |
| OTEL_EXPORTER_OTLP_TRACES_ENDPOINT | Required when enabled; full HTTP(S) URL ending /v1/traces |
| OTEL_EXPORTER_OTLP_METRICS_ENDPOINT | Optional URL ending /v1/metrics; absent means no metrics network export |
| CUSTOMER_TRACE_SAMPLE_RATIO | 0.1; finite 0–1; remote sampled flags do not override local policy |

Startup connects, checks database ownership, applies forward-only migrations,
validates installation metadata and only then listens. Migration initialization
has a 60-second deadline. Invalid configuration, conflicting migration checksums,
missing/incompatible metadata or listener failure exits nonzero. Shared migrations
must never be rewritten. Schema version 24 includes directories, administrators, grants, credentials,
independent sessions, replica-wide attempt counters and append-only audit. Every
customer-owned table has database-maintained non-null `created_at` and `updated_at`
TIMESTAMPTZ columns; creation time is immutable on updates. SQLx metadata is excluded. Startup upgrades a valid foundation version 1 database without resetting its
history; unknown future schemas are rejected.

## Interactive API reference

Passkey signup, enrollment, sign-in, recovery, management and policy operations
are included in the generated contract. Optional `CUSTOMER_PASSKEY_RP_ID` and
`CUSTOMER_PASSKEY_ALLOWED_ORIGINS` are validated and pinned before business startup;
both absent leaves the feature unconfigured. Schema 38 preserves existing methods
and defaults directory policy to disabled. Read the
[passkey guide](../../docs/customer-passkeys.md) before enabling policy.

Open [Scalar](http://127.0.0.1:3003/docs) after startup. The server publishes
its generated contract at `/openapi.json` and serves Scalar's JavaScript at
`/docs/scalar.js`; no CDN or Node runtime is needed. Try It uses this deployment.
The document covers the complete implemented API. Runtime protocol availability
is reported by each directory's discovery endpoint and depends on configuration.

The official `scalar_api_reference` Rust crate is pinned to 0.2.17 in the
adapter crate and Cargo.lock, including its bundled UI. Update that dependency
and rerun the documentation/browser tests when upgrading. Authentication
persistence, external fonts, Agent and telemetry are disabled. Do not put real
credentials into saved examples or shared request URLs. Documentation is public;
its content is static contracts, never runtime secrets or database contents.

## Health and shutdown

GET /health/live returns 200 with `{"status":"alive"}` without database I/O.
GET /health/ready returns 200 with `{"status":"ready"}` after a live compatible
metadata read, or 503 with `{"status":"unavailable"}`. Both use Cache-Control
no-store. Unsupported methods return 405; unknown paths return 404. Readiness
requires a compatible database and a healthy cleanup worker, plus the SMTP/delivery
worker when configured. Directory-specific protocol readiness is evaluated separately.
Poll at a moderate interval (for example five seconds), since each ready probe
uses a database connection. Database failure does not make liveness fail and
recovery restores readiness automatically.

SIGINT/SIGTERM stop admission and allow up to ten seconds to drain requests and
close the pool, followed by up to three seconds for telemetry shutdown. Telemetry
shutdown is bounded even if SDK workers or collectors stop responding.

## OpenTelemetry and Jaeger

```sh
docker compose --profile observability up -d jaeger
export CUSTOMER_TELEMETRY_ENABLED=true
export CUSTOMER_TRACE_SAMPLE_RATIO=1
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:4318/v1/traces
cargo run --locked -p customer-identity-api-server --bin customer-identity-api
```

Visit http://localhost:16686 and select customer-identity-api after requesting a
health endpoint. Jaeger v2 uses bounded ephemeral memory (10,000 traces; container
memory limit 512 MiB). Restarting loses traces. UI and OTLP HTTP ports bind only
to loopback. This is development tooling, not durable audit or production trace
storage. Existing Compose profiles do not require Jaeger. Stop only this service
with `docker compose --profile observability stop jaeger` when finished.

The backend uses OTLP HTTP/protobuf, not gRPC. A future container on the Compose
network would use http://jaeger:4318/v1/traces, not localhost. Jaeger is a trace
destination; point OTEL_EXPORTER_OTLP_METRICS_ENDPOINT at a separate metrics-capable
receiver when available. Do not send metrics to Jaeger's trace endpoint. No
Prometheus, Grafana or Collector stack is implicitly added.

Trace spans cover HTTP requests, database readiness and migrations. Metrics record
request count/duration and readiness outcome/duration with bounded dimensions.
Structured JSON logs correlate trace/span IDs for requests. OTLP log export is
not implemented. W3C traceparent is accepted; baggage and tracestate are discarded.
Trace identity is not authentication evidence. No bodies, raw paths/query strings,
cookies, credentials, user identifiers, SQL statements or database URLs are recorded.
SQLx statement logging and third-party raw diagnostic targets are disabled.

Exports are batched (2048 queued spans, batches of at most 512) with three-second
HTTP timeouts. Metrics export every 30 seconds with a cardinality cap of 128 per
stream. Overload drops telemetry; it never makes readiness depend on a collector.
Exporter errors are sanitized and reported at most once per minute per exporter.

Only the listed telemetry variables are supported. Ambient exporter headers and
compression variables are rejected when export is enabled because the SDK would
otherwise read them implicitly. Other overrides are not part of this contract;
resource identity, sampling, transport, bounds and timeouts are explicitly set.
Endpoint credentials, fragments and query strings are rejected. Initial exporters
target a trusted local collector; remote authentication is future work. Export
is disabled by default and creates no network clients.

## Verification

See the [shared customer verification commands](../../packages/customer-identity/README.md#verification).
Real PostgreSQL tests create and drop only randomly named fixture databases;
use a dedicated CREATEDB test role. The process smoke test uses the selected
local PostgreSQL Docker container and checks startup failures, readiness recovery,
redaction, both termination signals and optional Jaeger trace ingestion.

## Bootstrap implementation status

Optional bootstrap inputs create the initial deployment owner, PHC credential,
completion marker and audit event in a single transaction. Concurrent startup
creates one owner; restart never resets the credential. Files are capped at 4096
bytes and direct/file conflicts fail before database access. Remove initial inputs
after bootstrap. The initial account is marked as requiring password rotation.
Login through `POST /v1/admin/auth/login`, then replace the initial password via
`POST /v1/admin/me/password` using the issued bearer. Until replacement, ordinary
administration returns 403. Replacement invalidates existing sessions; log in
again with the new password. Passwords preserve exact bytes; new passwords require
at least twelve characters and at most 1024 UTF-8 bytes. No UI is included yet.

All own-account APIs use explicit Bearer authentication, never ambient cookies.
Bearer handles combine a public session selector with an independent random
secret; only purpose/directory/subject-bound verifiers are persisted. An administrator
handle cannot authenticate a customer, and a directory-user handle cannot cross
directories. Session validity and current security state are rechecked for protected
mutations. Profile changes and directory mutations require expected revisions.

Attempt limits are coordinated in PostgreSQL across replicas: per minute, 1000
per deployment, 200 per identity scope, 10 per canonical identifier and 50 per
trusted source. Expired buckets are removed under the same gate. Security mutations
currently serialize on one deployment advisory lock; this favors clear correctness
over write throughput and may be partitioned later with equivalent race tests.
HTTP bodies are capped at 16 KiB, queries at 2 KiB, URIs at 8 KiB and requests at
ten seconds. Password workers retain their capacity reservation if a request is
cancelled. Errors never include SQL, passwords, hashes or detailed parsing input.


## Challenge delivery

Delivery configuration is required to enable onboarding routes; without it they
return a sanitized 503. Set `CUSTOMER_MAIL_TRANSPORT=smtp`,
`CUSTOMER_CHALLENGE_KEY` and `CUSTOMER_DELIVERY_ENCRYPTION_KEY` (exclusive `_FILE`
sources are supported). Each key is an unpadded base64url encoding of 32 bytes;
all four challenge/delivery/admin-session/user-session keys must differ. Retain
these keys across restarts and include them in your secured backup procedure.
The dedicated delivery key encrypts transient outbox payloads with AES-256-GCM;
signing-key and upstream-provider custody separately use the configured local/KMS backend. No key is generated or silently replaced by the server.

Set `CUSTOMER_SMTP_HOST`, `CUSTOMER_SMTP_FROM`, `CUSTOMER_AUTH_UI_ORIGIN`, and
`CUSTOMER_SMTP_SECURITY=tls` (default port 465) or `starttls` (default port 587).
`CUSTOMER_SMTP_PORT` overrides the port. Optional `CUSTOMER_SMTP_USERNAME` and
`CUSTOMER_SMTP_PASSWORD` must be supplied together, directly or through exclusive
`_FILE` inputs. STARTTLS is mandatory, never opportunistic. The UI origin must be
HTTPS. The separate UI must handle `/identity-directories/{id}/{purpose}?token=...`
for activation, verification, recovery and invitation using server-only/native
forms; this API change does not implement that production UI.

For a local SMTP capture server only, explicitly select `CUSTOMER_ENVIRONMENT=local`
and `CUSTOMER_SMTP_SECURITY=local_fixture`, with a numeric loopback SMTP host and
no SMTP credentials. This also permits a loopback HTTP UI origin. A bounded,
explicit in-memory capture adapter is available to tests; there is no logging
fallback or public endpoint for retrieving mail tokens.

Configured delivery becomes a required readiness dependency. The worker probes
SMTP, claims one job immediately before sending, and processes at most 16 jobs per
batch. Each send has a 10-second total deadline and each lease lasts 60 seconds.
Retries use bounded backoff and stop after eight attempts. Expiry, consumption,
suspension or exhaustion purges encrypted payloads in bounded cleanup batches;
success purges the delivered payload immediately. Shutdown cancels the worker,
leaving unfinished leases for recovery after their deadline. SMTP delivery is at
least once: a crash after provider acceptance can repeat a message with its stable
Message-ID, but cannot duplicate an identity or consume a proof twice.


## Customer onboarding

Public signup accepts an identifier, display name and password, and returns the same
`accepted` result for new, existing and policy-disallowed accounts. New accounts
remain pending. The activation link proves identifier ownership before the stored
password can authenticate. `/auth/verification/resend` rotates pending activation
or verification proofs and sends a verification link; older proofs stop working.
Changing a directory to closed/invite-only before completion prevents public activation.

An administrator with `users.write` can invite a new or existing pending customer
under any active directory's signup policy. The recipient chooses their password;
the administrator receives only invitation metadata, never a link secret. Activation
resend is revision-checked and follows public signup policy. Use an explicit invitation
when enrollment must be authorized in a closed directory.

Recovery starts are non-disclosing. Successful recovery consumes the one-use proof,
replaces the password and invalidates current sessions atomically with audit. Password
changes require current-password reauthentication. The same transaction invalidates associated OAuth families. External-only customers
can enroll their first password after recent external authentication; enrollment
invalidates the previous sessions and grants.

## Groups and memberships

Group names and active/disabled lifecycle are revision-checked. DELETE retires a
group while retaining membership identities and audit history. Membership reads
include active state and current eligibility; disabled groups, inactive customers
and disabled directories cannot report eligible membership. Removal retains the
record, and re-adding it requires `expected_revision`. Group membership by itself
does not grant client assignment or scopes; those require explicit assignments and roles.

### Resource servers and scopes

Directory administrators can create, list, read, update and retire resource servers,
and create, list, update and retire their scopes. Resource namespaces and scope
names are immutable; retired names can be reused only with a new UUID. Resources
require HTTPS audiences (exact loopback HTTP is permitted for development).
Resource deletion requires retiring its scopes first. Scope catalog reads require
`roles.read`; resource reads/writes require `resources.read`/`resources.write`.
Every mutation checks the current revision and commits its audit event atomically.

Live client grants block scope deletion, including grants held by disabled clients.
Remove the explicit scope allowance or retire its client before deleting the scope.
Eligibility in the catalog does not imply assignment or permission to issue a token.

### Client registration

Client create/update bodies explicitly configure `token_endpoint_auth_method`
(`none` for public clients or `client_secret_basic` for confidential clients),
`authorization_code`, `refresh_token`, `client_credentials`, `require_pkce`,
`require_dpop`, exact `redirect_uris` and `post_logout_redirect_uris`, intrinsic
`oidc_scopes`, and API `scope_ids`. Include `name` and `enabled`; updates also
require `expected_revision`. Scope IDs are unique and directory-local. OIDC scopes
are separate and cannot be substituted for API scope IDs. Unsupported authentication
methods fail closed. Machine grants cannot be mixed with interactive grants.

Confidential registration initially has no secret. Issue or replace it through
`POST /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/secret`
with `expected_revision`. Save `client_secret` from that one response; later reads
return only `has_secret`. Rotation immediately replaces the purpose-bound verifier.
A credentialed confidential client cannot be converted to public. Client retirement
clears the verifier and removes live allowances while retaining its identity.
Discovery and issuance evaluate the current registration, key custody and hosted-UI configuration.

### Roles and mappings

Roles use unique same-directory resource `scope_ids`, never intrinsic OIDC scope
names or administrator permissions. Create/update bodies contain `name`, `enabled`
and `scope_ids`; updates additionally require `expected_revision`. Each directory
supports up to 200 live roles and each role up to 100 scopes. Names are unique among
live roles. Reads require `roles.read`; writes require `roles.write`.

User and group role mappings have their own IDs and removal revisions. Duplicate
subject/role links conflict, and role retirement requires removing all mappings.
Existing mappings on retired groups remain readable/removable for cleanup; new
mappings cannot target retired groups. All mutations commit audit atomically.
Roles and mappings alone do not grant client access. Explicit client assignments
and current effective-authority resolution enforce the separate access gate.

### Client assignments and authority preview

Client `/users` and `/groups` assignment endpoints accept `subject_id`; reads and
writes require `clients.read` and `clients.write`, respectively. Removal requires
the assignment's current revision. A client cannot be retired while assignments
remain, including assignments to inactive subjects. Remove those links explicitly.

`GET /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/effective-authority`
requires `roles.read` and an exact `client_id` query parameter. `limit` (1–100) and
`cursor` paginate scope entitlements. `eligible` combines current directory/user/client
state; `assigned` independently reflects direct or active-group access. Each returned
scope's `permitted` flag additionally requires current user entitlement and client
allowance. Results contain stable scope/resource IDs and current qualified names and
audiences. Duplicate role paths resolve once. Disabled/retired resources and scopes,
disabled roles, inactive memberships and disabled groups cannot contribute authority.

The resolver runs under the same security transaction lock as mutations. It fails
closed if stored state exceeds 10,000 active groups, 200 roles or 20,000 entitlements;
client allowance remains bounded to 100 scopes. Pagination re-evaluates current state
and is not a snapshot to reuse for authorization. Token issuance invokes
the same transaction-local resolver and validates every requested scope before committing.
Refresh additionally preserves the originally approved scope IDs, names and audiences;
new roles and reused names cannot expand an existing grant.


Signing uses explicit `CUSTOMER_SIGNING_BACKEND` configuration. `local_dev` requires
`CUSTOMER_ENVIRONMENT=local` and a persistent, independent 32-byte base64url wrapping
key via `CUSTOMER_SIGNING_ENCRYPTION_KEY` or `_FILE`. Back up this key separately
from PostgreSQL: replacing it makes existing protected keys unreadable. Production
`aws_kms` requires `CUSTOMER_KMS_REGION`, a symmetric `CUSTOMER_KMS_WRAPPING_KEY` ARN,
and comma-separated P-256 `CUSTOMER_KMS_SIGNING_KEYS` ARNs. Workload credentials need
GetPublicKey/DescribeKey/Sign on approved signing keys and Encrypt/Decrypt on the
wrapping key. Aliases and implicit local fallback are rejected. Stage replacement
signing keys, activate them, then retire old keys only after verification overlap.

Machine token issuance supports confidential `client_secret_basic` clients with
explicit API scope allowances. POST form-encoded `grant_type=client_credentials`
and `scope=resource:permission` to the directory token endpoint. Required DPoP uses
ES256 proofs with exact configured token URL and bounded freshness. Introspection
and revocation require the owning confidential client. Offline signature checking
cannot observe immediate directory, client, resource or session revocation; resource
servers needing immediate invalidation must use online introspection and enforce
DPoP when `cnf.jkt` is present. Discovery advertises only implemented, usable grants.

Hosted interaction routes are implemented independently of the production UI.
The compatible SSR UI must keep the opaque interaction handle and customer bearer
session server-side, use native sensitive forms, reject CSRF locally, and forward
its exact configured Origin plus `X-Interaction-Proof` to interaction APIs. Do not
hydrate handles, sessions, authorization codes or passwords into frontend state;
suppress authorization query strings in access logs and use no-referrer responses.


### Offline administrator recovery

The `customer-recover-owner` binary runs without an HTTP listener or platform
login. Run it with the customer database and authentication configuration, plus
`CUSTOMER_OPERATOR_RECOVERY_CONFIRM=restore-deployment-owner`,
`CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER` and
`CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER_FILE`. Direct verifier input is
also supported, but direct and `_FILE` inputs are mutually exclusive. The verifier
must match the API's Argon2 profile. The command restores an **existing** local
administrator as a deployment owner, invalidates their sessions and outstanding
management challenges, records an operator audit event, and requires password
rotation at next login. Restrict execution and database credentials to operators.

```sh
cargo run --locked -p customer-identity-api-server --bin customer-recover-owner
```

Administrator invitations and recovery use management-purpose challenges and the
configured encrypted delivery queue. Invitation acceptance creates the recipient's
password; the inviter never chooses it. Grants are separate explicit operations.
Permission-subset delegation is checked in the mutation transaction, and concurrent
owner removal/suspension cannot remove the last usable owner.

Organization invitation acceptance requires a current customer session with the
same verified email as the recipient and the inviter's still-current membership
or administrator authority. Resend replaces the previous proof. Invitation
responses contain delivery metadata only. The account-enrollment and membership
invitation workflows remain separate.

## Independent Docker deployment

Build from the repository root:

```sh
docker build -f apps/customer-identity-api/Dockerfile -t customer-identity-api:local .
cp apps/customer-identity-api/.env.example apps/customer-identity-api/.env
# Edit the private .env: persistent keys, bootstrap PHC and the actual public origin.
# Compose publishes port 3002; use http://localhost:3002 only for local development.
export CUSTOMER_POSTGRES_PASSWORD='replace-with-a-random-url-safe-password'
docker compose -f infra/customer/compose.yml --profile customer up --build -d
```

The dedicated Compose project owns only customer API/PostgreSQL services and the
`customer-postgres-data` volume. PostgreSQL is not exposed on the host. Set
`CUSTOMER_ENV_FILE` to an absolute private environment-file path and
`CUSTOMER_HOST_PORT` to override the local port. Compose database passwords must
be URL-safe because the connection URL embeds them. Never run `down --volumes`
on a deployment whose data must be retained. The image runs as UID/GID 65532.

Add `--profile customer-observability` for the optional customer Jaeger service
(UI on loopback port 16687). Configure `CUSTOMER_TELEMETRY_ENABLED=true` and
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://customer-jaeger:4318/v1/traces`.
Jaeger is a trace backend; metrics require a separate metrics-capable OTLP receiver.
Collector outages do not change authentication results. HTTP labels use route
templates; worker/provider labels come from a closed operation/outcome vocabulary.

Production origins require HTTPS. The local signing backend is refused outside
`CUSTOMER_ENVIRONMENT=local`. Production signing/provider-secret custody uses the
explicit AWS KMS configuration described above. SMTP is required for invitations,
activation and recovery; configured delivery health participates in readiness.
Interactive protocol and external login require the compatible hosted UI origin.
Machine credentials do not require a UI. No development fallback is selected.

## Organizations and external providers

Organization memberships are directory-local owner/admin/member records. They do
not grant directory administration, client assignment or resource scopes. Set a
client's `require_organization=true` to require an explicit `organization_id` at
authorization; consent/code/family store that organization and membership revision.
Membership removal, organization disable or revision change invalidates online use.
Solo users continue to use clients without this requirement.

Providers are created disabled. Configure their separate encrypted secret, then
enable using the current revision. Google uses its exact issuer, Microsoft uses a
single tenant UUID issuer (no `common`/`organizations` wildcard), and custom OIDC
uses exact HTTPS issuer/origin constraints. Upstream requests pin DNS to checked
public addresses, reject redirects/proxies, and bound time and response size.
Providers must advertise authorization code, ES256/RS256 and `client_secret_post`.
For local controlled fixtures only, `CUSTOMER_PROVIDER_FIXTURE_ORIGIN` permits one
exact HTTP loopback origin with local signing and local environment.

External start sets a short-lived HttpOnly browser-binding cookie. Callback checks
state/cookie, PKCE, nonce, issuer, audience, signature and time before issuing a local
session. Suppress callback queries and credentials in reverse-proxy/access logs.
The UI must handle the one-time session result without hydrated client state.
Automatic new enrollment requires open signup and an upstream verified email.
Providers that omit `email_verified` (including typical Microsoft configurations)
can authenticate existing explicit links; initial linking requires an existing local
account and recent authentication. Matching emails never merge identities.
Unlinking the last usable method is denied. Provider/link/policy revisions are
checked on sessions, code exchange, refresh, introspection and UserInfo.

## Backup, upgrade and retention

Back up PostgreSQL and retain the immutable public origin, verifier keys, delivery
wrapping key, and access to the selected signing/provider custody. Keep secrets in
an independent protected backup; database-only restoration cannot decrypt payloads
or preserve existing sessions. Rehearse restore into an isolated deployment before
upgrading. Stop writers for a consistent operational restore, restore the database
and matching secrets, start the new image, and verify readiness plus login/issuance.
Never point this API at the platform database. Startup accepts an exact known
migration prefix and applies forward migrations; unknown/future histories fail.
Do not downgrade a binary against a newer schema or rewrite applied migrations.

The required cleanup worker starts before readiness, processes at most 100 records
per statement and cancels safely. Expired DPoP proofs and obsolete limiter buckets
are removed; encrypted external transactions are purged at expiry. Expired tokens,
codes, completed interactions and refresh predecessors are removed only after their
retention window, retaining predecessors while descendants can authorize. Audit,
identity, grant and challenge/delivery metadata are retained for operator review;
there is no automatic audit erasure policy. Outbox payloads are purged on completion,
expiry or exhaustion; retry is leased/fenced and SMTP is at-least-once delivery.

Offline JWT verification can accept an already-issued access token until expiry
(up to 15 minutes, bounded by its session). Immediate revocation requires online
introspection/UserInfo/current authorization. Resource servers must validate issuer,
audience, signature, expiry and proof binding; merely decoding a JWT is insufficient.

## Full acceptance fixtures

```sh
CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-customer-completion-postgres CUSTOMER_TEST_POSTGRES_PORT=55439 uv run scripts/customer-protocol-smoke.py
python3 scripts/customer-container-smoke.py
```

The first uses the built debug binary, a disposable database, local SMTP and
Playwright Chromium with JavaScript disabled. An independent Python relying party
verifies ES256 signatures/claims and keeps tokens server-side. The second expects
image `auth360-customer-completion:local` and creates/removes only randomly named
Compose projects/volumes; it checks fresh install, foundation upgrade, bootstrap,
owner recovery and authentication with an unavailable collector. Neither fixture
contacts a real external identity provider or production SMTP/KMS account.

## Complete local observability

Use the optional [customer observability overlay](../../infra/customer/observability/README.md) for Collector, Jaeger, Prometheus, Loki and provisioned Grafana. It collects correlated API/UI logs and traces, native API metrics and span-derived UI metrics without changing identity credentials. The guide includes startup and executable end-to-end verification.

Public authentication options expose each eligible provider’s `id`, `name` and `kind`
for hosted login branding. Private registration metadata and secrets are not included.

Public directory authentication options include `allow_organization_creation` so customer
interfaces can display current creation eligibility; organization mutations still enforce
the current policy transactionally.

### Connected-service custody

Optional `CUSTOMER_VAULT_BACKEND` selects independent custody for connected-service
credentials. `local_dev` requires `CUSTOMER_ENVIRONMENT=local` and an independently
generated 32-byte base64url `CUSTOMER_VAULT_ENCRYPTION_KEY` (or `_FILE`). It must
not match either session key or the signing wrapping key. `aws_kms` instead uses
`CUSTOMER_VAULT_KMS_REGION` and an immutable `CUSTOMER_VAULT_KMS_WRAPPING_KEY` ARN,
separate from signing custody. Vault KMS requires envelope permissions, not signing
permissions. The Compose API's existing environment file supplies these settings.
Leaving all vault settings absent preserves existing identity functionality. Managed local
servers now provision independent vault custody automatically; existing servers
use the [managed vault upgrade procedure](../../infra/platform/README.md#managed-connected-apps-vault).
Keep the vault key with encrypted provider-data backups; do not reuse or replace
an established key during an upgrade.

Google client credentials belong in the admin **Connected apps** native form;
they are not infrastructure environment variables. Stored secrets are write-only.
Configuring a connector alone does not demonstrate a successful Google connection
or authorize an agent to use a customer's account.


## Provider authorization broker

Agents are first-class registrations of confidential backends. Create a connected app with its
provider endpoints, write-only client secret and exact provider scope catalog. Google Calendar,
Gmail, Salesforce and custom OAuth services use the same authorization boundary. No resource
server, action definition or local scope alias is created.

Choose **Agents → Create agent**, enter exact backend callbacks and select provider permissions
for each service. Auth360 atomically creates a confidential authorization-code client with S256
PKCE, a one-time secret and provider allowances. Keep the secret in the trusted backend. Assign
customers/groups to the application; each customer separately connects a provider account and
approves that application's exact scopes and expiry. Registration grants no customer access.

Customer **Connections** manages provider custody; **Agent access** manages per-application
approvals. Auth360 returns provider access tokens only to the authenticated matching backend;
refresh tokens remain encrypted in Auth360. Applications implement provider APIs and tools.
Revocation blocks future delivery; already delivered bearer tokens follow provider expiry and
revocation semantics. There are no Auth360-enforced budgets for downstream API calls.

See the [provider authorization guide](../../docs/customer-provider-authorization.md) for the
broker request/response contract, provider setup, limitations and breaking upgrade procedure.
The old Node demo is incompatible; its Python Sales Genie replacement is a separate change.

### Multiple connected services per agent

Presets configure authorization only. Gmail and Calendar use Google's official scopes plus
`openid` for verified account identity. Salesforce uses an HTTPS My Domain with authorization
code, S256 PKCE, client-secret authentication and a configured subset of provider scopes.
Custom services need code/PKCE, renewable credentials and a bearer-protected stable account
identity response. Configure endpoints, subject JSON pointer, exact scopes, optional revocation
and client authentication. Private destinations, redirects and oversized responses fail closed.
No read URL, response projection or provider business adapter is required.

Provider permissions are passed separately as `provider_scope`; ordinary login uses `scope`.
The broker audience is the directory issuer followed by `/provider-authorizations`. Keep local
OAuth token families server-side. Removing a binding invalidates only that service's grants.

The retired action endpoint returns HTTP 410 with migration guidance and performs no dispatch.
See the provider authorization guide before upgrading a deployment with legacy action grants.


### Provider scope catalog maintenance

Authorized administrators can edit Google Calendar/Gmail connector scope catalogs
using the revision-checked connector update API/native form. Provider client IDs,
endpoints and custom provider configuration remain fixed after registration. Blank
client-secret input retains the stored secret. A saved catalog change increments
connector revision and commits its audit record atomically, invalidating pending
consent and prior broker authorizations. Application provider-binding allowlists
must separately permit requested scopes, and customers must consent to any newly
requested provider permissions. Updating a catalog alone grants no customer data
access. Use read-only Calendar scope for event/holiday lookup; free/busy alone does
not permit event reads.

Account-level reconnect accepts `reconnect_account: true` with an owned
`reconnect_id`. It freezes the account's permission records and requests their
active scope union in one provider authorization. Callback validation commits one
canonical combined credential and supersedes old scope records atomically; it never
rewrites immutable scope identities or widens existing agent approvals. See
[provider authorization](../../docs/customer-provider-authorization.md) for the
combined-token approval boundary, failure behavior and compatibility.

Administrator connector catalogs support `kind`, literal case-insensitive `q`
(configuration name or immutable key), `limit` (1–100) and UUID `cursor` filters.
Filtered calls default to 25 records and return `next_cursor` plus complete
non-retired `provider_counts` for the authorized directory. No-query setup calls
retain their bounded complete-catalog behavior and fail closed above 100 records.
Search never inspects stored credentials. UI provider pages use server-side
pagination, so a match need not be on the currently loaded page.

## Persisted Connected app parents (schema 37)

`customer_connected_apps` stores directory-owned Connected app records. The existing
`customer_connector_registrations` table stores OAuth configurations and references
its parent with `connected_app_id`. A composite directory/parent/kind foreign key
prevents cross-directory or mismatched-adapter assignment. New directories get the
supported built-ins automatically; compatible kind-based configuration creation
assigns the canonical parent transactionally, including generic OAuth.

Catalog responses include `connected_apps` summaries and each configuration's parent
key. The optional `connected_app_id` filter validates parent ownership before
searching configurations. Existing kind filters, configuration IDs, OAuth callback
URLs and customer-delegated grants remain compatible. System-mode access is not added.

Migration 37 attaches existing and retired configurations without rewriting their
credentials, revisions, timestamps, customer connections or grants. Rehearse on an
isolated restored copy and deploy API/UI together; a schema-36 binary must not be
started against the upgraded database. Retain an access-restricted database and
custody backup for recovery. Never reset customer data to repair deployment drift.


Schema 39 adds default-enabled directory password allowance without changing
stored credentials or existing passkey flags. The current-policy GET at
`/v1/admin/identity-directories/{id}/authentication-methods` requires
`directory.read`; existing policy preview/apply require `directory.write`.
Directory proposals accept optional `allow_passwords` (omission preserves it);
application proposals cannot change directory allowances. The same serialized
policy owner checks all usable methods, audits changes and invalidates affected
customer sessions. Public authentication options expose effective password
availability. Direct password signup/login/invitation/recovery/setup and online
method-evidence checks enforce it. See [policy and rollout](../../docs/customer-passkeys.md#directory-authentication-methods).


Policy preview includes a bounded blocking-application list and total count; names
require clients.read and exclude foreign/retired records. The methods GET accepts
optional client_id under clients.read for the selected same-directory application's
requirement and revision. Application proposals retain clients.write authorization;
directory proposals retain directory.write. Neither reads nor preview commit policy.

## OVH remote custody

Production signing and vault custody may explicitly select `ovh_kms` with distinct immutable key UUIDs and mounted scoped mTLS credentials. Startup proves remote signing/contextual envelopes and pins adopted remote/public identity; no local/AWS fallback occurs. Key staging accepts `key_reference` (OVH UUID or AWS ARN); `kms_key_arn` remains an exclusive compatibility alias. The [k0s custody guide](../../infra/kubernetes/README.md#ovh-custody-profiles) lists every setting and the provider contract. Forward migrations preserve existing backend discriminators and local data.

## Relay360 transactional email

For optional `CUSTOMER_MAIL_TRANSPORT=relay360`, secret-file settings, all message purposes and failure semantics, see the [shared Relay360 mail guide](../../docs/relay360-mail.md). SMTP remains available for existing installations.
