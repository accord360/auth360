---
name: validate-fullstack-project
description: Validate Auth360 Rust API/contracts/example code, Start SSR frontend, OpenAPI contracts, PostgreSQL fixtures and production containers.
---

# Validate the full-stack project

Select checks for the changed boundary and report only commands actually run.
Use `vp` for frontend tools and Python for repository orchestration. Commands
below run from the repository root. App/package READMEs describe local setup;
`docs/README.md` links the detailed operational guides.

For documentation/skill-only changes, check relative links, app/package README
coverage, referenced commands against manifests, `git diff --check`, and changed
skills with the skill-creator `quick_validate.py` helper. Do not report old test
evidence as a new run or rerun unrelated application suites for prose edits.

## Frontend and contracts

```sh
vp check
vp run typecheck
vp test run
vp build
vp run contracts:check
uv run scripts/test-api-contracts.py
```

For SSR, auth, context, forms or routing changes, verify the affected production
browser case. The full harness requires PostgreSQL with CREATEDB, creates only
new randomly named databases, and runs both managed and standalone modes:

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres uv run scripts/web-browser-journey.py --verify-build-secrets
```

It checks real API journeys, route parity, delayed context switches, secret
canaries, themes and unavailable-service behavior. A skipped case is not passing
coverage. See the migration runbook for optional retained-image rollback checks.

## Rust

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

API tests using SQLx require DATABASE_URL and a role with CREATEDB. Build/check
against explicit standalone and managed runtime fixtures where behavior differs.
There is no frontend Rust/WASM target or separate UI Cargo feature matrix.

## Containers and automation

After infrastructure changes validate maintained profiles (apps, app_deps, full,
web, full-web, standalone, standalone-web and test), build API and Start images
from the root, and lint changed workflows with actionlint.

```sh
docker build -f apps/auth360-api-old/Dockerfile -t auth360-api-check .
docker build -f apps/auth360-web-old/Dockerfile -t auth360-web-migration-check .
python3 scripts/web-runtime-checks.py
```

The runtime check verifies both modes through process-local trusted TLS, origin
validation, secure cookies, readiness/configuration failures, request correlation
and graceful shutdown. It does not deploy a public service. Run Python syntax,
Ruff lint/format checks and relevant script behavior for automation changes.
Document any unavailable prerequisite or unexecuted release action explicitly.
