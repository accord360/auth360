# Development

The new Auth360 platform runs from `apps/auth360-api` and `apps/auth360-ui`.
Its [runtime guide](../infra/platform/README.md) documents the shared PostgreSQL
schemas, dedicated Customer Identity issuer, five workspace roles, trusted worker
and unified root Compose reset. Its [API inventory](platform-api.md) is independent
of both product and legacy contracts. The detailed Realm-based material below
continues to describe `apps/auth360-api-old` and `apps/auth360-web-old` unless
explicitly marked as a platform section.

Rust transport values and permission definitions belong to the API's
`src/contracts` modules; handler-specific DTOs stay beside their handlers.
Exported OpenAPI and generated TypeScript in `packages/api-client` are the web
contract boundary. The basic example remains an independent HTTP/JWT consumer.
Use the [app index](../apps/README.md) and [package index](../packages/README.md)
for component-specific setup; commands below run from the repository root.

## First-time setup

Use Rust from `rust-toolchain.toml`, the installed Vite+ `vp` CLI, Python 3.11+
and `uv`. Node/pnpm versions are pinned by `.node-version` and `package.json`.
Install frontend dependencies with `vp install --frozen-lockfile`.

Start PostgreSQL and create the API environment file:

```sh
docker compose up -d postgres
cp apps/auth360-api-old/.env.example apps/auth360-api-old/.env
```

The API embeds SQL migrations and applies them during startup. You do not need
to install the SQLx CLI for normal development.

### Local deployment-mode configuration

Select `managed` (Tenants, multi-Realm) or `standalone` (one self-hosted
Realm); see [`deployment.md`](deployment.md#deployment-modes) for the full
operational walkthrough of each, including standalone's manual Realm-seeding
step.

```sh
ENVIRONMENT=local
AUTH360_DEPLOYMENT_MODE=managed
AUTH360_CLIENT_SECRET_KEY=<unpadded-base64url-encoded-32-byte-key>
AUTH360_SIGNING_BACKEND=local_dev
AUTH360_DEV_KEY_ENCRYPTION_KEY=<different-unpadded-base64url-32-byte-key>
```

Use distinct random keys, not the `.env.example` placeholders. Unsafe or missing
configuration fails closed, and the local signing backend is refused outside
`local`.

`AUTH360_DEPLOYMENT_MODE` is required and accepts only `managed` or
`standalone`. The legacy `AUTH360_CONTROL_ENABLED` and
`AUTH360_UNIFIED_IDENTITY_ENABLED` flags are rejected, preventing a partially
enabled deployment.

Management requests authenticate with an opaque `HttpOnly` session cookie —
there is no bearer token or JWT on this path. A session is created by
`POST /authenticate` (management plane) or `POST /realm/{realm_id}/authenticate`
(Realm plane); the two planes' sessions never resolve against each other's
middleware. See [`management-authorization.md`](management-authorization.md).

OAuth authorization, token issuance, discovery, and JWKS are live once a
Realm has an active signing key and at least one supported Client — see
"Two identity planes" and "OAuth 2.1 / OIDC is issued, not just registered" in
[`architecture.md`](architecture.md). Until then, discovery reports the Realm
as not ready to issue rather than advertising endpoints it cannot serve.

### Two identity planes, locally

Management Users (global, administer Tenants/Realms) and Realm Users
(Realm-local, sign in to a Realm's OAuth Clients) are deliberately separate —
see [`architecture.md`](architecture.md#two-identity-planes-not-one). Enable
both locally with four distinct unpadded base64url 32-byte values:

```sh
AUTH360_ACCOUNT_CREDENTIAL_PEPPER=<unpadded-base64url-32-byte-key>
AUTH360_ACCOUNT_SESSION_KEY=<separate-unpadded-base64url-32-byte-key>
AUTH360_REALM_CREDENTIAL_PEPPER=<separate-unpadded-base64url-32-byte-key>
AUTH360_REALM_SESSION_KEY=<separate-unpadded-base64url-32-byte-key>
```

Do not reuse a value across the pair, or across planes. Missing or invalid
configuration fails startup rather than exposing partial credential
management, and `/ready` stays closed until the identity-plane cutover
migrations report complete and this process's own bootstrap (if configured)
finishes — see [`deployment.md`](deployment.md#readiness-diagnostics). There
is no cross-plane login: a management User administering a Realm has no
application identity in it, and a Realm User never receives management
authority.

## Development loop

Run the API from the repository root:

```sh
cargo run -p auth360-api-old
```

For automatic rebuilds and restarts, install [Watchexec](https://github.com/watchexec/watchexec)
once, then start the API watcher from the repository root:

```sh
cargo install --locked watchexec-cli
vp run dev:api
```

The watcher runs the API immediately and restarts it when API source, migrations,
Cargo manifests, the lockfile or the Rust toolchain file changes. Stop an existing
API process first so port 3001 is available. PostgreSQL and the configured API
`.env` are still required. Changes to `.env` require a manual restart. Each reload
recompiles and restarts the process; connections and in-memory state reset.

Run Start SSR and React with hot reload in another terminal:

```sh
cp apps/auth360-web-old/.env.example apps/auth360-web-old/.env
vp dev
```

The development UI uses `http://127.0.0.1:3002`; Compose uses port 3000.
Vite+ reads the app-local environment file. Production configuration is supplied
at runtime to the Node server, not embedded into browser assets.

The UI server requires `AUTH360_UI_ACCESS_MODE` set to `management` or
`standalone` — matching the API's `AUTH360_DEPLOYMENT_MODE` — plus an
absolute HTTP(S) `API_URL`; standalone additionally requires
`AUTH360_UI_STANDALONE_REALM_ID`. Set `AUTH360_UI_SECURE_COOKIES=true` when
serving over HTTPS. Any other access mode, a mode mismatched with the API, or
an unparseable `API_URL`, fails closed. See
[`management-authorization.md`](management-authorization.md) for how the
session cookie is resolved and authorized.

The default addresses (managed/`apps` profile) are:

| Service | Address |
| --- | --- |
| Auth360 landing page | `http://localhost:3000` |
| Sign up | `http://localhost:3000/register` |
| Administration console | `http://localhost:3000/console` |
| API | `http://localhost:3001` |
| PostgreSQL | `postgres://postgres:postgres@localhost:5432/auth360` |

Running the `standalone` Compose profile instead uses `:3010`/`:3011` for the
UI/API and a separate PostgreSQL on `:5434` — see
[`deployment.md`](deployment.md#local-stack).

## Tests and checks

With a local PostgreSQL instance running and `DATABASE_URL` set:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
vp check
vp run typecheck
vp test run
vp build
vp run contracts:check
```

These are the maintained Rust and frontend CI gates. API contracts are exported
without a database, validated for references and complete mode-specific route
coverage, then checked for generated TypeScript drift. The Node SSR frontend
build does not compile Rust or WASM.

The current root Compose file has no test runner profile. Run the Cargo checks
above against an explicitly configured PostgreSQL test database and role.

SQLx creates an isolated database for each `#[sqlx::test]`, applies migrations,
and removes it after the test. The configured Postgres user therefore needs
permission to create databases.

### End-to-end journeys and security checks

The following Python journey scripts exercise a running disposable local stack.
Start the API on 3001 and Start SSR on 3002 first, and pass the path to the file
capturing the API's stderr — local mode writes one-time verification and
recovery links there automatically (`[auth360-development-communication]
kind=... recipient=... action_url=...`; the token is a query parameter on
`action_url`).

```sh
cargo run -p auth360-api-old > api.log 2>&1 &
vp dev

python3 scripts/identity-plane-journeys.py api.log
python3 scripts/identity-plane-security-checks.py api.log
python3 scripts/realm-oauth-onboarding-journey.py api.log
```

All repository scripts are Python. See each script's module documentation for what it covers; they
exercise management signup/verification/login, Tenant switching, invitations,
Realm/Client/resource-set/role administration, Realm User and Group
directories, the OAuth authorization-code + hosted-login/consent flow, and
the corresponding security properties (non-enumeration, replay rejection,
CSRF/same-origin refusal, SSR/hydration secret exclusion, cross-Tenant and
cross-Realm isolation). They create throwaway identities with unique identifiers,
so they can be run repeatedly against the same database.
Use a disposable local stack with `AUTH360_SIGNING_BACKEND=local_dev` and distinct
local signing/client-secret keys. Override `AUTH360_E2E_API_URL` and
`AUTH360_E2E_BASE_URL` for other local ports. The API-only identity journey
optionally checks `AUTH360_E2E_STANDALONE_API_URL` (default port 3011).

`scripts/realm-oauth-onboarding-journey.py` walks the full guided-onboarding
path end to end: creating a Realm, activating a signing key, creating a
Resource Server and scope, creating an interactive and a machine Client,
using the same detail APIs to grant and confirm an allowed scope, granting
the provisioned Realm User Client access, provisioning/activating that Realm
User, exercising both the authorization-code + S256 PKCE grant and the
client-credentials grant, and calling `apps/examples/basic-example` with the
issued token. It needs the API started with `AUTH360_SIGNING_BACKEND=local_dev`
(see `apps/auth360-api-old/.env.example`) so it can activate a real signing key
through the same console endpoint an administrator uses.

`scripts/principal-identity-browser-e2e.py` preserves the historical operator-role
browser utility using Python Playwright over Chrome DevTools Protocol. It requires
the retired `operator_role_assignments`/`authorization_state` fixture schema and
performs role changes in that disposable database. It does not run against the
current management/Realm identity model. Its retained scenarios cover a realm-administrator user
journey, an auditor's read-only access plus denial of a crafted mutation
request, a security-administrator's credential-only scope, cross-Realm
non-disclosure, and — by inspecting rendered HTML, browser storage, cookies,
console logs, and captured network response bodies — that no session
verifier, password, or credential ever reaches the browser. Point it at a
Chrome instance with remote debugging enabled (`AUTH360_E2E_CDP_URL`,
default `http://127.0.0.1:9223`) and the console under test
(`AUTH360_E2E_BASE_URL`, default `http://localhost:3000`), and set
`E2E_REALM_ID`, `E2E_OTHER_REALM_ID`, and `E2E_OPERATOR_PASSWORD`. Run it with
`uv run scripts/principal-identity-browser-e2e.py`; its pinned dependency is isolated
using PEP 723 metadata. Legacy Start browser tests run with
`vp run --filter @auth360/web-old test:e2e` after `vp run build:legacy`.
The production journey harness selects this legacy package explicitly, independent
of the root platform build default. See [the migration runbook](migrations/ui-migration.md) for
the opt-in real-API fixture configuration and current coverage limitations.

## Production browser verification

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres \
  uv run scripts/web-browser-journey.py --verify-build-secrets
```

This runs production SSR in managed and standalone modes with newly created
fixture databases. It verifies route parity, sessions, authorization changes,
delayed context switches, hosted PKCE, recovery, unavailable services, themes,
responsive layout, hydration and secret canaries. The Node image's local TLS
and shutdown rehearsal is `python3 scripts/web-runtime-checks.py`; see the
[migration runbook](migrations/ui-migration.md) for image prerequisites and
cross-version rollback evidence. Native app delivery is outside this web UI.

## Adding a migration

Create a monotonically named SQL file under `apps/auth360-api-old/migrations`:

```text
YYYYMMDDHHMMSS_short_description.sql
```

Keep migrations forward-only once they have been shared. Add a corrective
migration rather than editing one that may already have run — that is why the
retired Todo scaffolding was dropped by a new migration instead of by deleting
the one that created it.

## Scope entitlement fixtures

Resource Server fixtures must supply an immutable slug; Scope creation takes a
local name, while OAuth uses `<resource-slug>:<local-name>`. Delegated token
fixtures also need a direct or Group Role granting the requested scope IDs.
Role bodies use `scope_ids`; the Application Permissions endpoints are retired.
See the [scope cutover guide](migrations/scope-entitlements.md) for existing
databases and the isolated Python migration test command.

## Identity lifecycle maintenance

The API owns an optional bounded cleanup worker, disabled by default. Configure
`AUTH360_IDENTITY_CLEANUP_*` in the API environment; the operator CLI requires an
explicit `DATABASE_URL` and does not load `.env`. See the [lifecycle runbook](runbooks/identity-lifecycle.md)
for preflight before upgrade, dry-run counts and retention fixtures.

## Custody development

The [custody runbook](production-custody.md) describes production configuration.
Tests inject a KMS transport and use disposable PostgreSQL databases; no AWS account
is required for the local suite. Development signing remains local-only.

## Federation fixtures

The [federation guide](federated-authentication.md#try-the-integration) provides
SQLx/provider and production-browser commands. Tests use a public test-only RSA
key and disposable databases; no Google or Microsoft credentials are required.

## Customer identity foundation

Use the [customer service guide](../apps/customer-identity-api/README.md) for its
independent configuration and dedicated database. The optional `observability`
Compose profile runs Jaeger for trace inspection. Database and process fixtures
use randomly named databases; commands and prerequisites are in the
[customer library verification guide](../packages/customer-identity/README.md#verification).
