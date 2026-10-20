# Auth360

Auth360 provides a management console and Realm-local OAuth 2.1 identity services.
The web console uses TanStack Start, React, TypeScript and SSR. The Rust
API owns authentication, authorization, protocol issuance and persistence.

| Path | Purpose |
| --- | --- |
| [`apps/auth360-web`](apps/auth360-web/README.md) | Start SSR web console and server-only BFF |
| [`apps/auth360-api`](apps/auth360-api/README.md) | Axum API, Rust contracts, domain services and SQLx migrations |
| [`packages/api-client`](packages/api-client/README.md) | Mode-specific OpenAPI documents and generated TypeScript |
| [`apps/examples/basic-example`](apps/examples/basic-example/README.md) | Independent JWT-verifying resource server |
| `scripts` | Python contract, journey, security and runtime verification |

## Develop locally

Install the Rust toolchain from `rust-toolchain.toml`, the Vite+ `vp` CLI, Python
3.11+, `uv`, and Docker. Node and pnpm are repository-pinned and managed through
`vp`; no Rust/WASM frontend toolchain is required.

```sh
vp install --frozen-lockfile
docker compose --profile app_deps up -d postgres
cp apps/auth360-api/.env.example apps/auth360-api/.env
cp apps/auth360-web/.env.example apps/auth360-web/.env
```

Configure the copied API environment file with distinct random keys/peppers and
matching UI/protocol origins before starting; see
[development](docs/development.md#local-deployment-mode-configuration). Then run:

```sh
cargo run --locked -p auth360-api
```

In another terminal from the repository root:

```sh
vp dev
```

Open <http://127.0.0.1:3002>. The API uses <http://localhost:3001>. The UI renders
initial HTML, hydrates interactions, and forwards authenticated operations from
its server. `API_URL` is private runtime configuration. Management Users and
Realm Users have separate identities, sessions and authorization.

## Containers

```sh
docker compose --profile apps up --build
```

Open <http://localhost:3000>. The `web` profile is an alias for the managed Start
stack. Standalone deployments use `--profile standalone` (alias `standalone-web`),
a separate database, the existing Realm/bootstrap prerequisites, and an explicit
`AUTH360_UI_STANDALONE_REALM_ID`. See [deployment](docs/deployment.md).

## Verify

```sh
vp check
vp run typecheck
vp test run
vp build
vp run contracts:check
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Rust tests require `DATABASE_URL` pointing to PostgreSQL with `CREATEDB`. For the
production browser suite in both modes, use a disposable administrative database:

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres \
  uv run scripts/web-browser-journey.py --verify-build-secrets
```

The runner creates and removes only its own randomly named databases. Container
runtime checks cover TLS, origins, cookies, readiness and graceful shutdown:

```sh
docker build -f apps/auth360-web/Dockerfile -t auth360-web-migration-check .
python3 scripts/web-runtime-checks.py
```

## Example integration

The [basic example](apps/examples/basic-example/README.md) accepts tokens minted
by Auth360 and verifies their signature, issuer, audience, expiry and scope. Its
Python runner obtains a machine token and calls the protected greeting endpoint.
Local credentials belong only in the example's ignored `.env`.

## Contributing and specifications

Read [AGENTS.md](AGENTS.md) and repository skills under `.agents/skills`.
Use the [documentation index](docs/README.md), [application index](apps/README.md)
and [package index](packages/README.md) to find component-specific guidance.
Behavioral and architectural work follows OpenSpec: propose, review, apply,
validate, sync, then archive. Use `openspec list` to inspect active changes.

- [Architecture](docs/architecture.md)
- [Development and checks](docs/development.md)
- [Management authorization](docs/management-authorization.md)
- [Containers and deployment](docs/deployment.md)
- [CI/CD](docs/ci-cd.md)
- [Migration evidence and rollback](docs/migrations/ui-migration.md)
- [Production rollout checklist](docs/migrations/production-rollout.md)
- [Template guide](docs/template-guide.md)
