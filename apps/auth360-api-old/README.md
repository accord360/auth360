> Legacy API preserved during the Auth360 platform rebuild. Run `cargo run -p auth360-api-old`; use its original database and configuration.

# Auth360 API

Rust/Axum HTTP API backed by PostgreSQL and SQLx. It owns management and
Realm-local identities, authorization, OAuth/OIDC issuance, signing, audit
events and persistence. The web console is a separate server that calls this
API; the API does not depend on the web app.

## Run locally

Run these commands from the repository root, using the pinned Rust toolchain:

```sh
docker compose --profile app_deps up -d postgres
cp apps/auth360-api-old/.env.example apps/auth360-api-old/.env
```

Configure the copied file before starting: select `AUTH360_DEPLOYMENT_MODE`,
set distinct random 32-byte base64url keys/peppers, and use the public origins
matching your local web and protocol addresses. See the
[development guide](../../docs/development.md#local-deployment-mode-configuration)
for all settings. Signing-key generation uses `AUTH360_SIGNING_BACKEND=local_dev`
only in the local environment. Standalone requires a preconfigured Realm and
bootstrap setup described in [deployment](../../docs/deployment.md#standalone).

```sh
cargo run --locked -p auth360-api-old
```

For automatic rebuilds and restarts on Rust or migration changes, install
Watchexec once with `cargo install --locked watchexec-cli`, then run
`vp run dev:api`. See the [development loop](../../docs/development.md#development-loop)
for watched files and restart behavior.

The default listener is `0.0.0.0:3001`. Debug builds load the API's local `.env`;
release deployments supply environment variables or supported mounted secrets.
Startup validates configuration, connects to PostgreSQL, applies embedded
forward-only migrations, and initializes bootstrap before listening.

`GET /health` checks database reachability. `GET /ready` also checks deployment
prerequisites; see [readiness diagnostics](../../docs/deployment.md#readiness-diagnostics).

## Code ownership

- `src/main.rs`: process startup; `src/lib.rs`: application state and routing.
- Feature modules: handlers, local DTOs, validation, SQLx queries and tests.
- `src/contracts`: cross-cutting errors, redacted secrets, permissions, Realm
  settings, OAuth/discovery and safe onboarding projections.
- `src/openapi.rs`: mode-specific schema composition; `migrations`: embedded
  schema history; `tests`: database and identity-plane integration coverage.

Management Users administer Tenants and Realms. Realm Users authenticate to
applications in exactly one Realm. Their sessions, credentials and authority
remain separate. Managed and standalone routes use the same Realm core.
Read [architecture](../../docs/architecture.md) and
[authorization](../../docs/management-authorization.md) before extending either.

## Resource directories

Realm OAuth Clients and Resource Servers expose additive `/directory` reads in
both modes. They accept literal case-insensitive `q` name search, `status`
(`active` or `disabled`), `sort` (`name_asc` or `name_desc`), `cursor` and `limit`
(default 25, maximum 100). Responses contain `items` and `next_cursor`.
Cursors are bound to the Realm, collection and filters; authorization is checked
on every request. Existing collection list endpoints remain compatible.
Direct GET detail endpoints resolve IDs independently of collection page limits.

## Contracts and checks

Annotate API-owned DTOs and handlers, then generate or verify from the root:

```sh
vp run contracts:generate
vp run contracts:check
uv run scripts/test-api-contracts.py
```

Export/generation requires Rust, Vite+ and Python/uv, but no running database or
API. Output lives in [the API client package](../../packages/api-client/README.md).

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p auth360-api-old
```

Database tests require `DATABASE_URL` pointing to a disposable local PostgreSQL
administrative database and a role with `CREATEDB`. SQLx creates isolated test
databases. The full Cargo workspace also tests the independent resource server.

Build the deployable from the root:

```sh
docker build -f apps/auth360-api-old/Dockerfile -t auth360-api-old .
```

The image builds and installs the `auth360-api-old` binary; its entry point uses
that same name after the legacy application move.

See [deployment](../../docs/deployment.md) and [CI/CD](../../docs/ci-cd.md) for
runtime configuration, supported signing backends, image publishing and rollout.

## Resource scope entitlements

Realm Roles now contain Resource Server scope IDs rather than Application
Permissions. Resource Server creation requires an immutable `slug`; OAuth API
scopes use `<slug>:<local-name>`. Role bodies use `scope_ids`, and the paginated
`/roles/scope-catalog` operation supplies choices with Role-read authorization.
Scope descriptions remain editable; local names are immutable. Both deployment
modes share the same resolver and issuance checks.

Existing databases require an explicit reviewed mapping and fresh-consent
cutover before protocol readiness. Follow the [scope entitlement migration
guide](../../docs/migrations/scope-entitlements.md); startup never automatically
drops legacy permission data or bypasses pending migration state.

## Console operations

Authorized overview/activity projections, Realm User session administration and
own-account sessions share the existing management middleware. Durable notifications
use a transactional PostgreSQL outbox and current source authorization. See
[console operations](../../docs/console-operations.md) for routes, pagination,
permissions, delivery timing and additive migration rollout. No worker or new
environment variables are required.

## Identity lifecycle maintenance

`src/lifecycle.rs` owns the optional cleanup worker and safe progress metadata.
Cleanup defaults to disabled. The operator binary `lifecycle-maintenance` supports
read-only `preflight` and bounded `cleanup` (dry-run unless `--apply`). Run preflight
before starting an upgrade against an existing database. See the [lifecycle
runbook](../../docs/runbooks/identity-lifecycle.md) for configuration, retention,
remediation, online revocation and rollback.

## Production custody

AWS KMS signing and versioned encrypted external credentials are available in both modes.
See [configuration, permissions and rotation](../../docs/production-custody.md).

## Upstream federated login

`src/federation` owns provider configuration, OIDC validation, plane-specific links
and transactions, and native-account APIs. External-only sessions participate in
existing Realm OAuth issuance and revocation. See the [federation guide](../../docs/federated-authentication.md)
for callbacks, custody, signup, policy and deterministic integration commands.

### Realm resource deletion

Both deployment modes expose authorized Delete actions for Realm users, clients,
groups, roles and resource servers. Confirmation names the asset; dependency
conflicts preserve it and guide administrators to the assignments to remove.

See [deletion, retention and rollout](../../docs/runbooks/identity-lifecycle.md#console-deletion-and-retention)
for retirement semantics, token expiry and rollback constraints.
