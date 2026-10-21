# Verification — 2026-10-21

## Scope and prerequisites

Implemented contextual OAuth integrity, transactional lifecycle invalidation,
current online token checks, and operator-only bounded cleanup. Existing HTTP
contracts and shared managed/standalone console components remain compatible.
The console operations prerequisite is accepted and archived.

Database fixtures use the local PostgreSQL administrative service on port 55432
with CREATEDB. SQLx and the browser harness create/drop isolated fixture databases.
A read-only preflight against the configured existing local database reported zero
invalid rows for all seven relationships. No cleanup apply command was run against
an existing developer or customer database.

## Database and API evidence

- Forward migrations `20261021000005` and `20261021000006`; published migration
  checksums were preserved. The second closes MATCH SIMPLE's nullable-subject bypass.
- Ten focused lifecycle tests cover contextual FKs, valid pre-login and machine
  rows, count-only failed preflight without ownership repair, whole-lineage replay
  retention including issued-access expiry, safe bounded dry-run/apply, audit and
  provenance retention, interrupted rollback/retry, replica locks/cadence, User
  revision rollback/invalidation and worker shutdown.
- HTTP regressions cover disable-versus-refresh and revoke-versus-refresh ordering,
  session expiry, inactive introspection/UserInfo after disable, and management
  session rejection after direct User disable without a revision bump.
- Introspection remains available to authenticated Clients when disabling the last
  active User makes new issuance unready. Offline JWT acceptance remains bounded
  by token expiry; the runbook explicitly describes online enforcement.

## Commands

- `DATABASE_URL=<local administrative DB> cargo test --locked --workspace`
  passed: 263 API tests, 33 database integration tests and seven resource-server
  example tests. The ten lifecycle tests were rerun after tightening batch lock
  timeouts; all passed.
- `cargo fmt --all --check` and workspace Clippy with `-D warnings` passed.
- `vp run contracts:generate`, `vp run contracts:check` and
  `uv run scripts/test-api-contracts.py` passed: 146 managed / 96 standalone
  operations, 75-page inventory, three automation tests. Generated HTTP artifacts
  have no drift.
- `vp check`, `vp run typecheck`, `vp test run`, `vp build` passed; 50 frontend
  tests across 13 files. Build output has the existing third-party module-directive
  warnings, with no failing checks.
- `DATABASE_URL=<local administrative DB> uv run scripts/web-browser-journey.py
  --verify-build-secrets` passed on the final migration set. Managed: 15 passed /
  two mode-inapplicable skips; standalone: 12 passed / five mode-inapplicable
  skips. Each mode's unavailable-upstream case passed separately. Navigation
  covered every applicable parity route, including SSR, keyboard, themes and
  delayed context switching. The server-only canary was absent from 126 published
  files/maps; no credential leakage assertion failed. Skips are not test coverage.
- Relative link targets in affected documentation and `git diff --check` passed.
  Strict OpenSpec validation passed for all 46 items.

## Operational limits

Cleanup defaults to disabled. The operator chooses dry-run or apply explicitly;
30-day retention, bounded batches and cancellation do not replace backup/restore
review or capacity planning. See the [runbook](../../../../docs/runbooks/identity-lifecycle.md).
Production-sized DDL/retention rehearsal and external rollout were not performed.
Docker images and container runtime checks were not rebuilt/run for this API-only
change; Compose profiles and container configuration are unchanged. Browser results
are process-local production-build evidence, not a production deployment.
