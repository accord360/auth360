# Implementation verification — 2026-10-21

This record covers implementation of the approved scope entitlement change.
Runtime migration tests used isolated SQLx databases and randomly named
`auth360_scope_fixture_*` databases on the local PostgreSQL test service.

## Executed checks

| Boundary | Command / result |
| --- | --- |
| Rust workspace | `cargo test --locked --workspace`: 242 API unit tests, 33 integration tests and 7 independent resource-server tests passed |
| Pending readiness | Focused `discovery_advertises_only_after_cutover_and_protocol_readiness` test passed after adding pending/active readiness assertions |
| Role editor migration status | Focused `retired_permissions_and_legacy_role_payloads_are_rejected` test passed with active/pending scope catalog assertions |
| Rust lint | `cargo clippy --locked --workspace --all-targets -- -D warnings` passed after the final catalog regression test |
| Frontend lint/format | `vp check` passed |
| Rust formatting | `cargo fmt --all --check` passed |
| Frontend types | `vp run typecheck` passed |
| Frontend unit tests | `vp test run`: 42 tests in 11 files passed, including separate migration-pending and genuinely empty Role editor states |
| Production build | `vp build` passed |
| Contracts | `vp run contracts:check` passed: 133/133 managed and 85/85 standalone operations; `uv run scripts/test-api-contracts.py` passed all 3 checks |
| Cutover tooling | `uv run scripts/test-scope-entitlement-cutover.py`: all 9 tests passed |
| Python quality | Ruff lint and formatting checks passed for both cutover scripts and both updated API journey scripts |
| Production browser | Final `scripts/web-browser-journey.py` run passed: 14 managed and 11 standalone cases, every applicable parity route, plus one unavailable-upstream case per mode |
| Build-secret isolation | `--verify-build-secrets` found the server-only canary absent from all 122 published files/maps on the final production build |
| OpenSpec and documentation | Strict validation passed for all 46 items; relative links in 20 changed Markdown files and `git diff --check` passed |

The workspace suite preceded the final additive Role catalog status field;
the focused API regression and final Clippy/contract checks cover that addition.
Browser applicability skips were two managed and five standalone cases; the
unavailable-upstream case ran separately in each mode. The build-secret run
caught an unrelated invitation journey navigating before creation completed.
After adding a success-message wait, the complete browser suite passed against
that same production build; no application code changed between those runs.

## Scenario evidence

- `contracts::scopes` tests cover slug boundaries, qualified names with colons
  and case, historical schema upgrades, preservation of assignment identities,
  new versus upgraded Realm activation and composite ownership constraints.
- Resource administration and Role tests cover immutable identities, qualified
  projections, deletion conflicts, scope membership validation, optimistic
  revisions, direct/Group unions, disabled resources and identity-plane isolation.
- OAuth tests cover excessive scope rejection, intrinsic OIDC scopes, current
  consent/code/refresh authority, permanent refresh narrowing, exact audiences,
  deleted/recreated scope identity and serialization of refresh with revocation.
  Existing PKCE, DPoP, refresh replay, logout, UserInfo, introspection and machine
  grant tests remain passing.
- The independent example rejects missing/unsupported model markers even with
  optional required-scope checking disabled; Role/permission claims provide no
  fallback authority.
- Cutover fixtures cover read-only reports without inferred mappings, stale
  manifests, foreign/duplicate/empty references, oversized Role unions, unused
  permissions, atomic rollback, idempotence, preserved relationships, old grant
  invalidation with live login sessions and guarded finalization.
- Production browser journeys cover Resource Server creation, qualified scope
  selection, Role creation/assignment/editing, effective authority, OAuth and
  machine access, both deployment modes, context isolation and direct route
  coverage. The Role editor screenshot regression additionally has focused UI
  and API tests distinguishing unfinished migration from an empty catalog.

## Deployment and acceptance actions

No existing Realm was activated, no legacy catalog was removed from the user's
database, and no external deployment or verifier upgrade was performed. Existing
Realms remain pending until the operator reviews explicit slug and permission
mappings and runs the documented cutover during maintenance. Finalization remains
a separate operator action. See the [cutover guide](../../../../docs/migrations/scope-entitlements.md).

The live development checksum mismatch was corrected by restoring the originally
applied preparation migration byte for byte and adding a forward correction.
Both migrations applied and the local API returned HTTP 200 from `/health`;
SQLx migration history and application identities were not rewritten.

The user accepted implementation and requested archival on 2026-10-21. The nine
capability deltas were synced to accepted specs and verified requirement by
requirement before archival. This acceptance does not authorize or claim an
external deployment, customer data cutover or downstream verifier rollout.
