# Legacy rename inventory

Recorded before implementation. Preserve legacy migrations and runtime semantics; update path/build references without converting data.

## Targets

- API: apps/auth360-api → apps/auth360-api-old; Cargo package/binary auth360-api-old; retain Rust library name auth360_api for existing handler/tests.
- UI: apps/auth360-web → apps/auth360-web-old; Node package @auth360/web-old.
- Contracts: packages/api-client remain legacy; add explicit legacy contract command aliases.
- Customer API/UI and shared packages remain in place.
- Default commands remain legacy until the new platform passes acceptance.

## Referencing files

- `.agents/skills/build-or-modify-ui-feature/SKILL.md`
- `.agents/skills/evolve-database-schema/SKILL.md`
- `.agents/skills/implement-fullstack-feature/SKILL.md`
- `.agents/skills/validate-fullstack-project/SKILL.md`
- `.github/dependabot.yml`
- `.github/workflows/cd.yml`
- `.github/workflows/ci.yml`
- `AGENTS.md`
- `Cargo.lock`
- `Cargo.toml`
- `README.md`
- `apps/auth360-api/.env.example`
- `apps/auth360-api/Cargo.toml`
- `apps/auth360-api/Dockerfile`
- `apps/auth360-api/README.md`
- `apps/auth360-api/src/bin/export-openapi.rs`
- `apps/auth360-api/src/bin/lifecycle-maintenance.rs`
- `apps/auth360-api/src/bin/seed_hello_oauth.rs`
- `apps/auth360-api/src/bin/seed_signing_key.rs`
- `apps/auth360-api/src/main.rs`
- `apps/auth360-api/tests/identity_plane_schema.rs`
- `apps/auth360-web/Dockerfile`
- `apps/auth360-web/README.md`
- `apps/auth360-web/package.json`
- `apps/customer-identity-ui/Dockerfile`
- `docker-compose.yml`
- `docs/admin-console.md`
- `docs/architecture.md`
- `docs/console-operations.md`
- `docs/deployment.md`
- `docs/design/identity-products-and-control-plane.md`
- `docs/development.md`
- `docs/entity-relationships.md`
- `docs/federated-authentication.md`
- `docs/identity-plane-migration.md`
- `docs/management-authorization.md`
- `docs/migrations/ui-migration.md`
- `docs/runbooks/identity-lifecycle.md`
- `docs/template-guide.md`
- `docs/threat-model.md`
- `package.json`
- `packages/README.md`
- `packages/api-client/README.md`
- `pnpm-lock.yaml`
- `pnpm-workspace.yaml`
- `scripts/api-contracts.py`
- `scripts/migration-inventory.py`
- `scripts/principal-identity-browser-e2e.py`
- `scripts/test-scope-entitlement-cutover.py`
- `scripts/web-browser-journey.py`
- `tsconfig.json`
- `vite.config.ts`

## Historical records

Archived OpenSpec and historical migration records retain their original paths; live guides explain the rename. Existing local environment files move with their app but are not printed or committed.
