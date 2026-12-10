# Local verification — 6 December 2026

Branch: `codex/directory-lifecycle-personal-workspaces`.
Fetched `origin main` successfully, then rebased without conflicts onto
`bc81a50fba825d6edfb01cf1a3be52fa39830e9b` (PR #39 platform UI health probes).
Tracked and untracked task edits were stashed and restored. All task changes remain
uncommitted. Nothing was pushed, deployed, merged or changed in production.

## Directory lifecycle

The closed UI dispatcher sends current expected_revision through POST disable/enable
and refreshes page state after success. HTTP handlers resolve current administrator
context; PgDirectoryStore checks directory authority/revision in a transaction,
applies the domain transition and writes audit atomically. Disabled -> Active already
works. Retired -> Active remains a domain error mapped to 409. No API/domain behavior
change was needed. The defect was the overview's non-active action projection.

- Six focused loader/presentation regressions cover Active, Disabled and Retired
  with/without write permission, current revision defaults and permanent-retirement
  messaging. Lifecycle actions exist only on the directory read workflow.
- Production-built browser regression used an isolated PostgreSQL container and
  temporary API/UI servers: clicked Disable, Enable and Retire, checked persisted
  statuses/revisions 2/3/4, inspected irreversible confirmation, reloaded after each
  transition, verified absent retired actions, and checked direct retired enable 409.
- `cargo test --locked -p customer-identity-domain --test administration`: 2 passed.
- `cargo build --locked -p customer-identity-api-server --bin customer-identity-api`:
  passed. `vp run --filter @auth360/customer-identity-ui build`: passed.
- Runner: `CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-lifecycle-test-db CUSTOMER_TEST_POSTGRES_PORT=35432 CUSTOMER_UI_TEST_GREP='directory lifecycle controls' uv run scripts/customer-ui-smoke.py`: passed, including runner runtime checks.

## Additional workspaces

- `PLATFORM_TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:35432/postgres cargo test --locked -p auth360-platform-adapters --test security_admission --test session_lifecycle --test postgres -- --include-ignored`: 3 passed after rebase.
  Covers atomic personal enrollment, current personal workspace HTTP access,
  authenticated POST /v1/workspaces returning 403, concurrent operation denial
  without creation audit, and legacy membership/invitation behavior. Existing
  identity-server creation succeeds in the same HTTP regression.
- `cargo clippy --locked -p auth360-platform-adapters --all-targets -- -D warnings`:
  passed. `vp run --filter @auth360/platform-ui build`: passed after rebase.
- Temporary local production UI check with a fixture API returned the signed-in
  overview with personal workspace navigation, availability explanation and no
  creation form. UI component regression also checks no form/button/upgrade link.

## Shared checks and limits

- `vp test run --project customer-ui --project platform-ui`: 25 files, 157 tests passed after rebase.
- Both UI package typechecks passed after rebase.
- `vp check` on all nine changed TypeScript/TSX files: no formatting, lint or type warnings/errors.
- `cargo fmt --all --check`, `git diff --check`, and
  `openspec validate restrict-additional-workspaces`: passed.
- Initial broad platform test invocation stopped at schema_namespace: it requires
  a separately initialized restricted platform schema, not a generic PostgreSQL
  URL. The affected tests were rerun explicitly and passed; the full suite is not
  claimed. Full monorepo/release checks and deployment were not requested or run.
- Existing teams remain accessible to authorized members. Valid existing invitations
  still create memberships under current rules. Personal workspaces retain existing
  owner-only behavior. A stricter personal-only access rule would revoke existing
  rights and needs a separate decision; no such migration was made.
