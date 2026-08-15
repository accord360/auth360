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
AUTH360_BOOTSTRAP_ADMIN_TOKEN=<at-least-32-byte-development-secret>
AUTH360_CLIENT_SECRET_KEY=<unpadded-base64url-encoded-32-byte-key>
AUTH360_SIGNING_BACKEND=local_dev
AUTH360_DEV_KEY_ENCRYPTION_KEY=<different-unpadded-base64url-32-byte-key>
```

Use distinct random keys, not the `.env.example` placeholders. Control requests
require `Authorization: Bearer <bootstrap token>`. This is a bootstrap mechanism,
not production administrator identity. Unsafe or missing configuration fails
closed, and the local signing backend is refused outside development/test.

OAuth metadata and JWKS are public. OIDC discovery returns not found until a
usable OpenID Provider exists.

### Realm User administration

The Principal/User migration is applied at API startup but its routes and
capabilities remain disabled by default. After the control plane is configured,
enable the capability locally with a separate unpadded base64url 32-byte pepper:

```sh
AUTH360_PRINCIPAL_IDENTITY_ENABLED=true
AUTH360_USER_CREDENTIAL_PEPPER=<separate-unpadded-base64url-32-byte-key>
```

Do not reuse the operator credential pepper. Missing or invalid configuration
fails startup rather than exposing partial credential management. This enables
administrative User lifecycle only, not User login, OAuth/OIDC, or Sessions.
See [`principal-identity.md`](principal-identity.md).

### Realm User authentication

After Principal identity is enabled and the authentication migration is live,
local hosted password login can be enabled with distinct key material:

```sh
AUTH360_USER_AUTHENTICATION_ENABLED=true
AUTH360_USER_SESSION_KEY=<separate-unpadded-base64url-32-byte-key>
AUTH360_HOSTED_LOGIN_BASE=http://localhost:3000/login
```

The API defaults interactions to five minutes, idle expiry to thirty minutes,
and absolute expiry to eight hours. Use the API to create an interaction, then
open its returned `login_url`. The hosted page creates only an application User
Session; OAuth/OIDC is still unavailable. See
[`user-authentication.md`](user-authentication.md).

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

During the development-only bootstrap phase, set
`AUTH360_UI_ACCESS_MODE=development_bootstrap`,
`AUTH360_UI_BOOTSTRAP_MODE=development`, and the same
`AUTH360_BOOTSTRAP_ADMIN_TOKEN` as the API. For the normal operator flow, set
`AUTH360_UI_ACCESS_MODE=operator` and the console Client configuration described
in [`operator-access.md`](operator-access.md). Both modes fail closed when their
required values are absent or unsafe.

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

Keep migrations forward-only once they have been shared. During very early
template customization, it is fine to replace the example Todo migration before
any environment depends on it.
