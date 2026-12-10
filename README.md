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

Host commands are `vp run dev:web`, `vp run dev:api` and `vp run build`.
Root contract commands target the platform; Customer Identity contracts remain independent.
The retired Realm applications are no longer workspace members. Their historical
setup records are under [legacy history](docs/history/legacy-apps/README.md).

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
