# Deletion conformance — 2026-10-24

## Implementation

Both modes use the same authorized deletion actions for Realm users, groups,
roles, OAuth clients and resource servers. User/client deletion is irreversible
retirement; group/role/resource dependency rules remain enforced. Forward
migrations 20261024000001 and 20261024000002 preserve historical references,
release active email uniqueness and prohibit new or updated assignments to
retired assets. Intrinsic credentials and callback rows remain historical data.

The design inventory accounts for dependent tables and protocol lookups.
Deletion revokes server-side sessions, refresh families, pending interactions
and codes atomically with its audit event. Offline JWT validators continue to
honor an already issued token until expiry; restoration is not supported.

## Evidence

- User HTTP retirement test: authenticated identity, foreign Realm concealment,
  unauthenticated denial, dependency conflict, forced audit failure with rollback,
  success, repeated deletion/not found, login refusal, session revocation,
  immutable tombstone and distinct-identity email recreation.
- Client HTTP retirement test: denial, success, not found, irreversible lifecycle,
  retained callback history and directory exclusion.
- Retirement concurrency test: a concurrent callback/configuration insertion
  waits for the Realm lock and then rejects the retired target.
- OAuth retirement tests: outstanding authorization codes and refresh tokens
  reject retired users and clients; no active refresh families remain.
- Shared confirmation unit test: default cancellation focus, pending/duplicate
  submission protection, actionable conflict, no navigation on failure,
  cancellation clears error and unmount removes transient dialog state.
- Production clients journey covers all five deletion actions in both modes,
  cancellation, dependency conflict and scoped success navigation. Anonymous
  requests for all five detail types redirect to login without deletion controls.
  Existing context-switch journeys verify old content unmounts.
- Wide (1440px) and narrow (375px) production dialog screenshots inspected for
  legible consequences and visible confirm/cancel controls.

## Checks

- Frontend check, typecheck, 64 unit tests and production build passed.
- Contracts check passed: 175 managed and 125 standalone operations; all
  documented. Contract script regression suite: 3 passed.
- Rust workspace: 324 tests passed. Two subsequently added OAuth retirement
  regressions passed; focused retry also passed the retirement-permissions test
  and both retired-schema tests. An initial overlapping SQLx test invocation
  collided on a fixture database name; sequential rerun passed.
- Rust formatting and Clippy with warnings denied passed.
- Strict OpenSpec change validation and accepted-spec validation passed.

Tests use disposable
databases; no production identities are deleted by these checks.

## Operational documentation

API/web READMEs link the lifecycle runbook, which documents dependency removal,
retirement, token expiry and forward-only rollback constraints. No deployment or
Git commit is part of this archive.


Final production browser run passed: managed 20 and standalone 17 tests,
plus one unavailable-upstream test per mode. Every applicable parity route was
covered. Healthy-run skips: 2 managed and 5 standalone (signing-disabled fixture
not selected, unavailable upstream tested separately, and managed-only signup/
Tenant cases in standalone). Skips are not counted as passing coverage.
Final deletion screenshots were inspected at 1440px and 375px in both modes.
