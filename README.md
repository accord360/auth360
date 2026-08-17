# Auth360

A deliberately small Rust monorepo for starting a full-stack application:

| Path | Purpose |
| --- | --- |
| `apps/auth360-api` | Axum HTTP API |
| `apps/auth360-ui` | Dioxus full-stack UI with its own SSR server and mobile clients |
| `packages/shared` | Types shared by the API and UI |

Auth360 is an identity product: Accounts and Workspace Users, Realms as issuer
boundaries, OAuth 2.1 Clients, and Groups for granting Client access at team
scale. It uses PostgreSQL through SQLx with embedded, forward-only migrations.

## Prerequisites

- Rust stable
- The Dioxus CLI 0.7: `cargo install dioxus-cli@0.7.9 --locked`
- PostgreSQL, or Docker for the included local stack

The included toolchain file installs the WebAssembly target automatically.

## Run locally

Start PostgreSQL:

```sh
docker compose up -d postgres
```

Start the API (it runs pending migrations on startup):

```sh
cp apps/auth360-api/.env.example apps/auth360-api/.env
cargo run -p auth360-api
```

In a second terminal, start the UI server and web client together:

```sh
cd apps/auth360-ui
dx serve --web --port 3000
```

Open the public landing page at <http://localhost:3000>. Its `Log in` action
signs in against an Account, and `Sign up` opens customer onboarding when that
fail-closed API capability is enabled. The console remains at
<http://localhost:3000/console>. The first response is rendered by the
Dioxus UI server and then hydrated in the browser. The API listens separately on
<http://localhost:3001>.

The UI server reads the backend API address at runtime:

```sh
API_URL=https://api.example.com dx serve --web
```

For native development, set the public URL of the Dioxus UI server. Native apps
call its server-function endpoints but do not use SSR:

```sh
SERVER_URL=http://192.168.1.10:8080 dx serve --android
SERVER_URL=http://192.168.1.10:8080 dx serve --ios
```

## Run with Docker

Build and start PostgreSQL, the API, and the web UI:

```sh
docker compose --profile apps up --build
```

Open <http://localhost:8080>. The Dioxus server renders HTML, serves the hydrated
web client, and exposes same-origin server functions that call the API service.

Run the full test suite in Docker against a dedicated test database:

```sh
docker compose --profile test run --rm test
```

## Quality checks

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --exclude auth360-ui --all-targets -- -D warnings
DATABASE_URL=postgres://postgres:postgres@localhost:5432/auth360 cargo test --locked --workspace --exclude auth360-ui
cargo clippy --locked -p auth360-ui --no-default-features --features server --all-targets -- -D warnings
cargo clippy --locked -p auth360-ui --no-default-features --features web --target wasm32-unknown-unknown -- -D warnings
```

## Turn this into a new app

1. Rename the package names if desired.
2. Keep transport-safe request/response types in `packages/shared` so the UI server, native clients, and API stay aligned.
5. Add authentication, tracing exporters, and deployment manifests when the app requires them.

## AI coding agents

The repository includes vendor-neutral instructions in [`AGENTS.md`](AGENTS.md)
and portable [Agent Skills](https://agentskills.io) under `.agents/skills/`.
Agents that support these open conventions discover them automatically. Other
agents can read `AGENTS.md`, which indexes each skill and explains when to load
it.

### Spec-driven development with OpenSpec

The template is initialized with the OpenSpec `spec-driven` schema, project
context, baseline capability specs, and vendor-neutral workflow skills. OpenSpec
requires Node.js 20.19 or newer:

```sh
npm install -g @fission-ai/openspec@latest
openspec list
```

Start a behavioral or architectural change with `/openspec-propose "your idea"`
in agents that expose skill commands, or ask another agent to use the
`openspec-propose` skill. Review the generated proposal, design, spec deltas, and
tasks before using `openspec-apply-change` to implement them. Run
`openspec update` after upgrading the CLI to refresh the managed workflow skills.

## Documentation

- [`docs/architecture.md`](docs/architecture.md): boundaries and dependency rules
- [`docs/management-authorization.md`](docs/management-authorization.md): permissions, roles, resource sets, and how a request is authorized
- [`docs/development.md`](docs/development.md): local setup, checks, and migrations
- [`docs/deployment.md`](docs/deployment.md): images, Compose, and production notes
- [`docs/ci-cd.md`](docs/ci-cd.md): CI checks, GHCR publishing, and optional GitOps delivery
- [`docs/template-guide.md`](docs/template-guide.md): renaming packages and keeping the codebase small

The root `scripts/` directory is intentionally empty (apart from `.gitkeep`) and
reserved for project automation added later.
