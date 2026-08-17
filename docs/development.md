# Development

## First-time setup

Install the stable Rust toolchain and Dioxus CLI:

```sh
rustup show
cargo install dioxus-cli@0.7.9 --locked
```

Start PostgreSQL and create the API environment file:

```sh
docker compose up -d postgres
cp apps/auth360-api/.env.example apps/auth360-api/.env
```

The API embeds SQL migrations and applies them during startup. You do not need
to install the SQLx CLI for normal development.

### Local auth-kernel configuration

Control-plane routes are disabled by default. To exercise them, configure:

```sh
AUTH360_ENV=development
AUTH360_CONTROL_ENABLED=true
AUTH360_CLIENT_SECRET_KEY=<unpadded-base64url-encoded-32-byte-key>
AUTH360_SIGNING_BACKEND=local_dev
AUTH360_DEV_KEY_ENCRYPTION_KEY=<different-unpadded-base64url-32-byte-key>
```

Use distinct random keys, not the `.env.example` placeholders. Unsafe or missing
configuration fails closed, and the local signing backend is refused outside
development/test.

`AUTH360_CONTROL_ENABLED` alone is not enough: the `/v1` router is mounted only
when `AUTH360_UNIFIED_IDENTITY_ENABLED` is also set, because management requests
authenticate as an Account. Configure both, per the next section.

Management requests carry `Authorization: Bearer acs.<session handle>`, obtained
from `POST /account/authenticate`. There is no bootstrap bearer; that mechanism
was removed with the Operator model.

OAuth metadata and JWKS are public. OIDC discovery returns not found until a
usable OpenID Provider exists — and note that no authorization or token endpoint
is implemented, so metadata advertises no grant types.

### Workspace User administration

There is one human identity model. Sign-in credentials belong to an Account,
Workspace membership and profile belong to a Workspace User, and a Realm names
that person through a credential-free subject link. Enable it locally with
distinct unpadded base64url 32-byte key material:

```sh
AUTH360_UNIFIED_IDENTITY_ENABLED=true
AUTH360_ACCOUNT_CREDENTIAL_PEPPER=<unpadded-base64url-32-byte-key>
AUTH360_ACCOUNT_SESSION_KEY=<separate-unpadded-base64url-32-byte-key>
```

Do not reuse one value for both. Missing or invalid configuration fails startup
rather than exposing partial credential management, and `/ready` stays closed
until the cutover migrations report complete. There is no per-Realm human login:
people sign in once against their Account and reach an application through an
explicit assignment. See
[`unified-identity-migration.md`](unified-identity-migration.md).

## Development loop

Run the API from the repository root:

```sh
cargo run -p auth360-api
```

Run the Dioxus SSR server and web client with hot reload in another terminal:

```sh
cd apps/auth360-ui
cp .env.example .env
dx serve --web --port 3000
```

From the workspace root, specify the binary package explicitly:

```sh
dx serve --web --package auth360-ui --port 3000
```

In debug builds the UI server loads `apps/auth360-ui/.env` using its manifest
path, so the same file works whether `dx serve` starts in the UI directory or
at the workspace root.

The UI server requires `AUTH360_UI_ACCESS_MODE=account` — the only accepted
value — and an absolute HTTP(S) `API_URL`. Set `AUTH360_UI_SECURE_COOKIES=true`
when serving over HTTPS. Any other access mode, or an unparseable `API_URL`,
fails closed. See [`management-authorization.md`](management-authorization.md)
for how the session handle is resolved and authorized.

The default addresses are:

| Service | Address |
| --- | --- |
| Auth360 landing page | `http://localhost:3000` |
| Administration console | `http://localhost:3000/console` |
| API | `http://localhost:3001` |
| PostgreSQL | `postgres://postgres:postgres@localhost:5432/auth360` |

## Tests and checks

With a local PostgreSQL instance running and `DATABASE_URL` set:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --exclude auth360-ui --all-targets -- -D warnings
cargo test --locked --workspace --exclude auth360-ui
cargo clippy --locked -p auth360-ui --no-default-features --features server --all-targets -- -D warnings
cargo test --locked -p auth360-ui --no-default-features --features server
cargo clippy --locked -p auth360-ui --no-default-features --features web --target wasm32-unknown-unknown -- -D warnings
```

These are the commands CI runs. The UI crate is excluded from the workspace
commands and checked separately because its `server` and `web` features have
different dependency and `cfg` surfaces; a single default-feature build would
cover neither.

Or run the tests in containers with an ephemeral test database:

```sh
docker compose --profile test run --rm test
```

The test container connects to the isolated `postgres-test` service rather than
the persistent development database.

SQLx creates an isolated database for each `#[sqlx::test]`, applies migrations,
and removes it after the test. The configured Postgres user therefore needs
permission to create databases.

### End-to-end journeys and security checks

Two scripts exercise a running stack rather than a test harness. Start the API
on 3001 and the UI on 3000 first, and pass the path to the file capturing the
API's stderr — both scripts read one-time verification links out of it, which
requires `AUTH360_COMMUNICATION_MODE=development_log`.

```sh
cargo run -p auth360-api > api.log 2>&1 &
dx serve --web --package auth360-ui --port 3000 &

scripts/unified-identity-journeys.sh api.log
scripts/unified-identity-security-checks.sh api.log
```

`unified-identity-journeys.sh` walks signup, verification, login failure and
success, Workspace switching, invitation activation, Realm and Client creation,
role delegation and revocation, Client assignment and revocation, and logout.
It also asserts the negative paths those flows depend on: single-use
verification tokens, stale-revision conflicts, and non-disclosing responses for
foreign objects.

`unified-identity-security-checks.sh` covers secret scanning, enumeration
resistance, token and session replay, CSRF/same-origin refusal, SSR leakage,
security headers, and cross-Workspace access.

Both create throwaway accounts stamped with the current time, so they can be run
repeatedly against the same database.

## Mobile and desktop

The UI crate supports `web`, `desktop`, `mobile`, and `server` features. Dioxus
builds a server alongside each full-stack client during development. For a
deployed native client, compile in the public Dioxus server address:

```sh
SERVER_URL=https://app.example.com dx bundle --android --release
SERVER_URL=https://app.example.com dx bundle --ios --release
SERVER_URL=https://app.example.com dx bundle --desktop --release
```

SSR is web-only. Native clients render locally, then call the same explicit
server-function routes on `SERVER_URL`.

## Adding a migration

Create a monotonically named SQL file under `apps/auth360-api/migrations`:

```text
YYYYMMDDHHMMSS_short_description.sql
```

Keep migrations forward-only once they have been shared. Add a corrective
migration rather than editing one that may already have run — that is why the
retired Todo scaffolding was dropped by a new migration instead of by deleting
the one that created it.
