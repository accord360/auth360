# Auth360

Auth360 is a platform for Customer Identity and, later, Workforce Identity.
The new platform uses its own Customer Identity deployment for authentication,
then manages separate personal/team workspaces and local customer servers.
Workforce Identity is currently a catalog entry only.

| Path | Purpose |
| --- | --- |
| [`apps/auth360-api`](apps/auth360-api/README.md) | Platform API and trusted local deployment worker |
| [`apps/auth360-ui`](apps/auth360-ui/README.md) | Platform SSR console and server-only BFF |
| [`packages/auth360-platform`](packages/auth360-platform/README.md) | Workspace policy, persistence, authentication and lifecycle |
| [`packages/auth360-platform-api-client`](packages/auth360-platform-api-client/README.md) | Independent generated platform contract |
| [`apps/customer-identity-api`](apps/customer-identity-api/README.md) | Reusable Customer Identity product API |
| [`apps/customer-identity-ui`](apps/customer-identity-ui/README.md) | Independent product console and hosted authentication |
| [`apps/auth360-api-old`](apps/auth360-api-old/README.md) | Preserved legacy API |
| [`apps/auth360-web-old`](apps/auth360-web-old/README.md) | Preserved legacy console |

## Run the new platform locally

Preserve `COMPOSE_PROFILES=*` from `.env.example` in local configuration. Run:

```sh
docker compose --profile app_deps up -d --build
docker compose --profile apps up -d --build
```

The first command starts the shared PostgreSQL dependency, dedicated authentication
product and containerized bootstrap. The second starts the platform UI at
`http://localhost:3000`, API and trusted worker. Managed servers join the same root
Compose project. Plain `docker compose down -v` is the destructive full reset,
including retained managed data; it does not remove images or source files.
See [the infrastructure guide](infra/platform/README.md) before resetting.

Explicit host commands are `vp run dev:platform:web`, `vp run dev:platform:api`,
and `vp run build:platform`. Existing root defaults remain on the legacy console
until the [acceptance checklist](openspec/changes/archive/2026-10-26-rebuild-auth360-platform/tasks.md)
is complete. Legacy commands remain available through `dev:legacy:web`,
`dev:legacy:api`, `build:legacy` and `legacy:contracts:check`.

## Python workspace

The root `pyproject.toml` and `uv.lock` manage a shared `.venv` for Python
development, including the [Sales Genie](apps/examples/sales-genie/README.md)
workspace member. Use Python 3.13 or 3.14 and run from the repository root:

```sh
uv sync --frozen --all-packages --all-groups
uv run ty check
uv run ruff check apps/examples/sales-genie
```

Select `${workspaceFolder}/.venv/bin/python` in your editor. `ty` discovers the
root environment automatically; it checks Sales Genie source by default. Runnable
repository scripts with inline uv dependency metadata retain their isolated
environments. Sales Genie setup and application commands remain in its README.

## Legacy development reference

The following instructions describe the preserved Realm-based legacy application.

### Develop locally

Install the Rust toolchain from `rust-toolchain.toml`, the Vite+ `vp` CLI, Python
3.11+, `uv`, and Docker. Node and pnpm are repository-pinned and managed through
`vp`; no Rust/WASM frontend toolchain is required.

```sh
vp install --frozen-lockfile
docker compose --profile app_deps up -d postgres
cp apps/auth360-api-old/.env.example apps/auth360-api-old/.env
cp apps/auth360-web-old/.env.example apps/auth360-web-old/.env
```

Configure the copied API environment file with distinct random keys/peppers and
matching UI/protocol origins before starting; see
[development](docs/development.md#local-deployment-mode-configuration). Then run:

```sh
cargo run --locked -p auth360-api-old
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
stack. Use `full` to include Jaeger, or `app_deps` for PostgreSQL and Jaeger only.
Standalone runtime mode requires separately configured images; it is not a
profile in the current Compose file. See [deployment](docs/deployment.md).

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
docker build -f apps/auth360-web-old/Dockerfile -t auth360-web-migration-check .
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
