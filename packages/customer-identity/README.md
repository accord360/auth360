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

Agents remain first-class software actors in their own navigation section. Create a connected
app first: its resource server and supported local action scopes are provisioned automatically.
The connector detail links to the resource; the resource links back to the connector. Provider
OAuth scopes are separate from local action scopes; only adapter-supported actions are offered.

Choose **Agents → Create agent**, enter exact backend callbacks, and select multiple connected
apps and actions. The API atomically creates a confidential authorization-code client with PKCE,
a one-time secret and the selected scope allowances. Save the secret in the agent backend.
Use the linked application to assign customers/groups and configure their role entitlements;
registration never creates customer authority. Customers separately connect and consent to each
service. Additional connected services derive their scope automatically. Existing explicit
registration APIs and customer grants are preserved during upgrade. Connector creation requires
`resources.write` in addition to `connectors.write`; guided actor creation also requires
`clients.write` and `connectors.read` alongside `agents.write`.
