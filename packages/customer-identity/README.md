# Customer identity libraries

Customer-owned libraries used by the [customer identity API](../../apps/customer-identity-api/README.md).
This directory groups crates; it is neither a crate nor a nested Cargo workspace.
Placement in packages does not make customer policy shared with workforce.
Shared authentication mechanisms remain in [identity-core](../identity-core/README.md).

| Crate | Responsibility | Dependencies |
| --- | --- | --- |
| [customer-identity-domain](customer-identity-domain/README.md) | Directory, account, organization and authorization policy values | Shared identity domain |
| [customer-identity-application](customer-identity-application/README.md) | Focused identity, administration, protocol and delivery ports | Customer domain and shared identity domain |
| [customer-identity-adapters](customer-identity-adapters/README.md) | HTTP, PostgreSQL, telemetry and configuration parsing | Application contracts and infrastructure libraries |
| customer-identity-api-server in apps | Configuration selection, constructor injection, listener and lifecycle | Adapters and runtime |

Cargo dependency direction is inward. Domain/application do not import Axum,
SQLx, Tokio or OpenTelemetry. The server chooses concrete implementations.
Narrow ports and separate modules preserve SOLID without generic CRUD repositories
or a global service locator. Atomic operation ports keep transaction ownership in adapters.

The existing Realm design supplies the behavioral baseline: Realm users map to
customer application identities; issuer/keys/clients/scopes to the authorization
server; groups/roles/client access to application authorization; hosted forms and
protocol flows to the customer authorization server. Scoped queries, composite
foreign keys, revisions and atomic audits protect those workflows. Administrator and application identity planes remain distinct.
Platform Tenant/workspace ownership and provisioning are not customer-library
responsibilities. Directory/customer administration, password sessions and challenge/delivery
infrastructure, authorization, OAuth/OIDC, organizations and external-identity
workflows are implemented. Existing accounts, hashes and tables are not migrated.

## Verification

Customer Identity passkeys use schema 38, shared WebAuthn verification and
product-owned scoped ceremonies/policy. Hosted native signup, existing password
and external enrollment, backup/management, sign-in and saved-code-plus-email
recovery are exposed through generated API contracts. Read [passkey custody and
setup](../../docs/customer-passkeys.md) before configuring RP identity; no existing
directory is automatically enabled. [Verification evidence](../../openspec/changes/archive/2026-11-14-add-shared-core-passkeys/verification.md)
distinguishes executed automated checks from manual device qualification.

From the repository root:

```sh
cargo fmt -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server --check
cargo clippy --locked -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server --all-targets -- -D warnings
cargo test --locked -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --locked -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server --no-deps --document-private-items
CUSTOMER_TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres cargo test --locked -p customer-identity-adapters --test postgres -- --ignored
cargo build --locked -p customer-identity-api-server
python3 scripts/customer-foundation-smoke.py --postgres-container auth360-postgres-1 --jaeger
python3 scripts/customer-docs-smoke.py
```

The process smoke command requires a running local PostgreSQL container with its port
published (default 5432) and the optional Jaeger profile. Omit --jaeger to exercise
process behavior without a trace backend. Unit/HTTP/telemetry tests do not require
PostgreSQL; database tests are explicitly ignored in the default run and must be
run separately before claiming database behavior passed. Also run the three
identity-core crates' tests when changing shared dependencies.

The documentation browser test requires the root `vp install --frozen-lockfile`
dependencies and Playwright Chromium (`vp exec playwright install chromium`). It
starts the customer binary against a random fixture database, blocks external
browser requests, checks Scalar rendering and sends a liveness request through
Try It. The fixture database/process are always cleaned up. Select a different
running PostgreSQL container/port with `CUSTOMER_TEST_POSTGRES_CONTAINER` and
`CUSTOMER_TEST_POSTGRES_PORT` (defaults: `auth360-postgres-1`, `5432`).

## Record timestamps

Every customer-owned table includes non-null `created_at` and `updated_at`
`TIMESTAMPTZ` columns, defaulted by PostgreSQL. The `customer_touch_updated_at`
trigger preserves creation time and updates modification time on writes. Audit
immutability still rejects audit updates/deletions. Forward migration 5 backfills
older rows, preserving existing creation times; SQLx's internal metadata is excluded.
Every later table migration must include these columns and the trigger. The real
PostgreSQL timestamp test inventories all owned tables so a missing pair fails CI.

## Guided agent and connector setup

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


Provider binding approval duration is developer-owned registration, protected by
current management permissions and revisions. Schema 36 adds its bounded value and
safe audit metadata without changing provider credentials or existing deadlines.
Hosted authentication checks freshness before binding; current customer sessions
are reused when eligible. See the [provider guide](../../docs/customer-provider-authorization.md#session-reuse-registered-duration-and-saved-connections)
for duration/session compatibility, customer disclosure and scoped audit history.

## Connected apps and OAuth configurations

Schema 37 introduces directory-owned `customer_connected_apps` parents. Existing
OAuth configurations remain in `customer_connector_registrations`, linked by a
composite directory/app/kind foreign key. Supported apps are seeded transactionally
for new directories; compatible configuration creation reuses the canonical parent.
The forward backfill retains retired records, original metadata and all credential/
authorization identities. This is a configuration hierarchy, not a system-account
mode or a new customer grant. See the API README for rollout and compatibility.
