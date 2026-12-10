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
vp run --filter @auth360/customer-identity-ui build
vp run contracts:check
uv run scripts/test-api-contracts.py
```

For SSR, auth, context, forms or routing changes, build both maintained UIs and run the affected production browser case:

```sh
python3 scripts/web-browser-journey.py --verify-build-secrets
```

The current harness starts disposable API fixtures and production UI processes, verifies platform/admin/hosted routes in English/Hindi, saved language preferences and browser IANA-zone rollover, scans public bundles for server configuration and stops its processes. It does not validate live APIs or provider integrations. Native authentication and consent guards have maintained UI tests. Retired managed/standalone TLS rehearsals are historical under docs/history/legacy-apps.

## Rust

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Database tests require the owning API guide’s explicitly selected disposable PostgreSQL fixture and appropriate CREATEDB privileges.
There is no frontend Rust/WASM target or separate UI Cargo feature matrix.

## Containers and automation

After infrastructure changes, validate current Compose profiles with `docker compose config --quiet`, run offline Kubernetes render checks when relevant, and build affected current Dockerfiles from the root. Lint changed workflows with actionlint when available. Do not start services, remove volumes or deploy as a side effect of code checks.

```sh
docker build -f apps/auth360-api/Dockerfile -t auth360-api-check .
docker build -f apps/auth360-ui/Dockerfile -t auth360-platform-ui-check .
docker build -f apps/customer-identity-ui/Dockerfile -t auth360-customer-ui-check .
```

Run Python syntax and relevant script behavior checks for automation edits. Report unavailable tooling and unexecuted container/TLS/provider checks explicitly.
