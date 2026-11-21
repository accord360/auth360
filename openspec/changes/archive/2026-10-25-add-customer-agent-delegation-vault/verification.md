# Implementation evidence

This change remains in progress. Checked tasks describe only verified completed slices;
they do not imply that agent consent/execution or the live Google rehearsal is complete.

## Shared UI extraction (tasks 9.1–9.4)

- Renamed the package to identity-core-ui, migrated both apps' shared primitives and
  pure presentation controls, centralized semantic themes/palettes, and retained
  product/server/session/preference persistence in hosts.
- shadcn CLI info resolves both app aliases to the shared package's components,
  utils and theme stylesheet. The package exposes component/lib/hook subpaths.
- Both app typechecks passed; UI unit suites passed 89 tests in 22 files.
- Changed UI sources passed vp lint.
- Both production UI builds passed.
- Both Docker images built with frozen dependency installation and shared-package paths:
  customer UI 9f8405ee3dd6, Auth360 web 4c769cfc4a34.
- Production customer smoke passed all 23 browser journeys plus restart/replica-cookie,
  collector-outage, API-outage/recovery, missing-production-key, assets and log checks.
  These exercise existing customer behavior; they are not new agent-vault E2E coverage.
- Full repository vp check reports formatting in unrelated existing files and generated
  contracts. Changed UI sources were formatted separately; do not report full vp check as passed.

## Custody compatibility (task 2.3)

- Added explicit fixed fixtures for all 16 existing envelope/token context encodings.
- Local vault tests reject namespace, owner, scope, record, generation, purpose and key
  substitution. Simulated KMS tests exercise independent envelope-only configuration,
  namespace dimensions, purpose and ciphertext substitution and dependency outage.
- cargo test --locked -p identity-core-adapters --features aws-kms passed.
  Simulated KMS is not live AWS evidence.

## Personal connection and registration implementation

- Added authenticated native connection start/callback/reconnect transport with exact configured
  UI origin, independent HttpOnly proof, server-sealed browser/session binding, one-use state,
  PKCE/nonce and safe callback outcomes. No local login session is created by connection consent.
- Fake-provider PostgreSQL coverage verifies customer/browser substitution, cancellation/replay,
  current policy changes, missing renewable credentials/scopes and same-account generation changes.
- HTTP coverage verifies origin rejection, safe eligible-service options, cancellation and replay;
  credentials are not returned in options or connection metadata.
- Customer Connections offers native Connect/Reconnect, policy-aware choices, callback guidance and
  separately described local/upstream revocation. Unit SSR coverage verifies form/CSRF boundaries.
- Disconnect now validates the current session/revision and removes local authority in one transaction.
  A separate bounded worker retries upstream revocation after local disconnection. Late rotated
  credentials are retained only for cleanup, never restored to execution custody. Tests cover outage,
  retry spacing, successful purge, late-response cleanup and remaining disconnected status.
- Agent administration validates an existing confidential interactive client, registered scope and
  configured connector without creating entitlements or customer grants. Named setup selectors and
  readiness guidance are present. Registration/duplicate/missing-scope/disable tests pass.
- Current checks: 39 disposable PostgreSQL tests; 92 UI tests in 22 files; both app typechecks;
  customer contracts generation/check; affected core/customer crates clippy with warnings denied.

- Shared domain/application/adapter tests with simulated KMS passed; the same four delegation
  contract tests now exercise both customer and workforce-like namespace hosts for consent,
  employer-policy denial, expiry, scope/revision substitution, budgets, refresh and disconnect.
- Production smoke rerun: 23 browser journeys plus runtime restart/replica cookie, collector outage,
  API outage/recovery, missing production key, assets and log checks passed. New agent execution
  is not among these journeys. Changed UI lint passed without warnings; Rust formatting passed.

## Internal runtime authentication and local deployment

- Added the narrow `AgentRuntimeAuthentication` application port and customer adapter.
  The adapter composes existing local token/session/entitlement validation and requires
  a persisted delegation, confidential interactive client, exact audience/local scope,
  current connection generation and applicable DPoP. Public introspection is unchanged.
- All 40 disposable PostgreSQL tests passed after adding a proof-bound runtime journey.
  The focused runtime journey additionally passed expiry and missing-scope checks.
  Cases cover ordinary-token denial, valid bound customer access, wrong audience/directory,
  client/policy/connection changes, revocation, required proof and proof replay. Valid machine
  access tokens and OIDC ID tokens are explicitly rejected by the runtime port.
- Affected application/adapter clippy with warnings denied and Rust formatting passed.
- Customer API, UI and dedicated PostgreSQL are running under `infra/customer/compose.yml`.
  API `http://localhost:3002/health/ready` and UI `http://localhost:3012/health/ready`
  returned ready. The UI image is `auth360-customer-ui:delegation-work` (`173c1abc0fdc`).
  This is local development deployment with separately generated ignored vault custody;
  no Google credentials were configured or printed.
- Rebuilt and deployed API image `auth360-customer-api:delegation-work` (`4db8dd3624e4`).
  Both API and UI readiness probes passed after the API replacement.

## Hosted consent and execution implementation (2026-10-25)

- Migration 28 adds frozen agent consent snapshots. Hosted authorization validates
  the exact local resource/scope/connector mapping and current customer assignment
  and entitlements. The native consent form selects only an owned, eligible
  connection and discloses limits and busy-time data exposure.
- Shared core consent finalization and execution admission compose narrow ports.
  Customer adapters commit grant/code bindings and audit atomically. Agent access
  list/detail/revoke stays owner-scoped and revokes mapped local OAuth authority.
- Execution authenticates the token-derived actor and customer, checks current
  authority, obtains a usable credential through shared refresh orchestration,
  then serializes final admission and call-budget reservation before dispatch.
  Intent/completion audit is transactional. Repeated operation keys do not
  dispatch again; changed arguments conflict. Failed completion persistence
  returns an unknown outcome without calendar data.
- The fixed Google adapter accepts only a bounded primary-calendar time window
  and projects busy intervals. Provider credentials and event contents are not
  executor outputs.

### Recorded automated evidence

These checks ran during this implementation session; they are not live Google
evidence. Temporary logs are local diagnostic artifacts, not committed fixtures.

- Shared core suites: 50 tests passed across domain/application/adapters,
  including the same four delegation contracts for customer and workforce-like
  hosts (command: cargo test --locked -p identity-core-domain
  -p identity-core-application -p identity-core-adapters).
- Disposable PostgreSQL suite: 41 passed using CUSTOMER_TEST_DATABASE_URL and
  cargo test --locked -p customer-identity-adapters --test postgres --
  --ignored --test-threads=4.
- hosted_agent_consent_ownership_limits_and_revocation covers denial, ownership,
  generation, limits, listing and revocation.
- refresh_scope_identity_and_audience_ceilings also exercises real encrypted
  persistence with a fake action transport, idempotency, argument conflict,
  intent-audit rollback, completion-audit failure/unknown replay, and concurrent
  budget exhaustion. The focused test passed again after adding audit-failure
  assertions.
- Existing vault tests cover fencing, rotating response uncertainty, owner
  isolation, reconnect, disconnect/late refresh and bounded upstream revocation.
- Affected Rust clippy passed with --locked --all-targets -- -D warnings; Rust
  formatting passed.
- Customer contracts generation and drift check passed.
- Frontend suite: 92 tests across 22 files passed. Customer UI typecheck,
  changed-source lint and production build passed.
- Production customer smoke: 24 browser journeys passed, plus restart/replica
  cookies, collector outage, API outage/recovery, missing production key, asset
  and log checks. The new journey exercises native agent consent, owned account
  selection, grant listing and revocation using a disposable seeded connection.
  It does not perform Google authorization or independent-demo execution.
- Demo Node tests pass for independent login, callback binding/replay, repeated
  server-held authority, online denial after revocation, cancellation, rotated
  local refresh, account mismatch and HTML secret canaries.

### Deployment

- API image auth360-customer-api:delegation-work (1332a95f82de) and customer UI
  image auth360-customer-ui:delegation-work (15ad15ef99be) built and deployed.
  API port 3002 and UI port 3012 readiness probes passed.
- Optional demo image auth360-customer-agent-demo:delegation-work (acd65bba2898)
  built with retained server-side authority and safe local refresh. Demo startup
  uses synthetic IDs and a local fixture client secret; readiness alone does not
  mean it is connected to Finsnap.
- Compose config validation passed. The dedicated customer stack runs without
  workforce/platform services. File-backed demo secrets are copied privately
  at startup and the Node process runs unprivileged.

## Still outstanding

The live Google rehearsal is blocked on deployment configuration. On 2026-10-25,
the running localhost:3012 admin console showed “No identity directories yet”;
a read-only query of its configured customer database also returned zero
directories. The user's reported Finsnap configuration is not present in that
deployment. No credentials have been recovered, printed, or guessed.

Remaining acceptance includes the complete independent-demo browser chain,
live Google consent/action/renewal/revoke, the full new-screen keyboard/narrow/theme
matrix and fresh-operator walkthrough. Task checkboxes remain open where the full
specified acceptance has not been demonstrated. Do not archive or describe this
change as complete until that evidence exists.

The demo is deterministic and single-process; sessions/tokens are memory-only.
Provider renewal and local OAuth renewal are separate. Upstream consent followed
by local persistence failure attempts immediate revocation; unlike disconnect's
durable cleanup queue, a failed initial-save cleanup is best effort.

## Follow-up verification and demo reuse

- Re-ran all 41 disposable PostgreSQL tests successfully, then added and passed
  a focused admit/revoke ordering case: a provider call already admitted may
  finish after revocation commits, while subsequent execution cannot dispatch.
- Re-ran the simulated-KMS core adapter suite successfully. This is not live AWS.
- Re-ran 24 production browser journeys successfully, then expanded the agent
  journey to verify narrow layouts, keyboard focus restoration and all eight
  light/dark palette combinations on customer Agent access and Connections.
- Demo tests now cover server-side reuse, rotated local refresh, cancellation,
  online revoked-authority denial and logout cleanup. Callback errors redirect
  to the conversation with a safe message, stripping code/state from the URL.
- API/UI/demo container logs contained zero matches for the test secret canaries.
  Browser/runtime canary assertions also passed. No language model is used, so
  there is no live model-trace claim.
- Connected-app native-form tests and connector HTTP tests verify write-only
  replacement; agent HTTP validation and production consent fixtures verify
  prerequisite enforcement without implicit assignment or entitlements.
- Affected Rust clippy passed again after the ordering test.

## Creation pages follow-up
Creation actions now navigate to addressable full pages in both consoles. Native secret forms remain standalone. Verified agent registration SSR, production directory creation reload/cancel/validation and group/organization submission. Fresh checks: 29 customer UI unit tests, 24 production browser journeys plus runtime checks, console TypeScript, changed-file lint, production build and Docker UI build (3030945d3c76). This does not establish multi-connector support or live Google execution.

## Multi-connector deployment — 2026-10-25

Implemented per-agent connector bindings, separate consent/grant boundaries, Google
Calendar plus Salesforce/custom OAuth catalog and native full-page configuration.
Salesforce currently exposes profile read; custom OAuth exposes one fixed GET with
explicit scalar projection. Neither supports arbitrary runtime HTTP or CRM writes.

Verification actually run:
- PostgreSQL integration suite: 41 passed, including migration/restart compatibility,
  multiple-service consent selection, API binding create/duplicate/foreign rejection,
  binding removal, vault refresh fencing and revocation.
- Core adapter tests: 27 unit tests, 1 custody test and 2 ES256 fixture tests passed.
- Customer UI: 29 unit tests passed; production build passed.
- Production browser harness: 25 journeys passed, including native Salesforce/custom
  setup without JavaScript, plus restart/cookie, outage, assets and log checks.
- Targeted core/customer adapter Clippy with warnings denied passed.
- Customer OpenAPI generated and UI catalog regenerated; strict OpenSpec validation passed.
- Docker API image `430346cc7a5b`, UI image `d76f0c7c7e6d` built and deployed.
  API, UI and independent demo restarted; readiness returned success on 3002, 3012, 3022.
  Existing database volume retained and forward migration applied.

Live Google/Salesforce/custom-provider consent and upstream API execution were not
performed with real accounts in this revision. Browser and database evidence uses
controlled fixtures and must not be represented as live-provider acceptance.

## Automatic actor setup and connector resource linkage — 2026-10-25

Agents remain first-class actors. Native creation provisions a dedicated confidential
OAuth client and multiple selected connector actions atomically, showing its secret
once. Connector creation and the forward migration provision linked resources and
local action scopes; additional agent bindings derive their scope automatically.
Existing customer assignment and role requirements remain enforced. Provider OAuth
scopes are distinct from the local action catalog; only supported actions are exposed.

Verified: 42 PostgreSQL tests, including old-schema linkage migration and preservation
of existing bindings; a subsequent focused HTTP test also verified rollback after
a deliberate audit insertion failure. 26 production browser journeys and runtime
checks passed, including native multi-connector creation, one-time no-store secret
handling and reciprocal resource links. UI typecheck and 29 unit tests passed again
after adding bot/plug icons. Final targeted adapter Clippy, contract drift checks,
Rust formatting, diff whitespace and strict OpenSpec validation passed.

Live provider consent/execution remains unverified; the previous acceptance limits
still apply. This follow-up does not complete those outstanding live-provider tasks.

Deployment verified: API image `340fbbe544d3` and UI image `7582269d4fd4`
rebuilt. API, UI and demo containers recreated and healthy; readiness returned
HTTP 200 on ports 3002, 3012 and 3022. Existing PostgreSQL volume retained, schema
version 30 applied, and the existing connector has both resource and action-scope
links populated (1 connector, 1 resource link, 1 scope link).

## Safe deletion and console polish — 2026-10-25

Implemented permanent agent/connector retirement with permission-checked impact
previews, revision/dependency snapshot checks, atomic audit and owned-dependency
retirement. Legacy/shared clients remain intact. Disabling remains separate from
deletion. Customer tokens and live connector credentials are not returned by
previews; queued provider revocation uses a protected token and captured routing,
with bounded retention and explicit pending/unsupported/unconfirmed outcomes.

Both consoles now share the account avatar/name/sign-out row, top-right appearance
popover and aligned desktop footer borders. Radix controls supply real open-state
chevrons, focus and dismissal. Native preference POST forms retain a no-JavaScript
fallback. Connections uses compact provider-neutral cards with nearby actions and
omits an empty filtering table.

Fresh checks after implementation:
- 42 PostgreSQL integration tests passed, including deletion permissions, foreign
  isolation, stale confirmation, audit rollback, repeated deletion, preservation
  of other bindings and legacy clients, pending callback rejection, refresh fencing
  after deletion, retry, unsupported cleanup and expired-token purging.
- Both UI TypeScript projects and all 29 customer UI unit tests passed.
- Affected adapter/API Clippy passed with warnings denied.
- Customer contract drift, changed-file UI lint and OpenSpec validation passed.
- All 27 production browser journeys passed, including deletion confirmation,
  shared footer alignment and real dropdown states. Runtime restart/replica cookie,
  collector outage, API outage/recovery, missing production key, assets and log
  checks also passed.
- API and UI production builds passed. Docker API image `def0ce939c55` and UI
  image `03963058fc7d` were deployed; the existing demo container was restarted.
  Readiness returned HTTP 200 on ports 3002, 3012 and 3022. PostgreSQL data was
  retained and schema version 31 applied. `git diff --check` passed.

These fixtures do not constitute a real Google/Salesforce/custom-provider consent,
refresh or execution rehearsal. The earlier outstanding live/demo acceptance tasks
remain open; no claim of full change completion or production readiness is made.

### Appearance and avatar follow-up

Removed the redundant interactive Apply accent button while retaining it in the
no-JavaScript fallback. Added form spacing and fixed the shared account avatar
to a non-shrinking 36px square so both console avatars remain circular.
Customer UI typecheck, 29 unit tests, the targeted production shared-account
browser journey and runtime checks passed. Rebuilt and restarted the UI container.

### Resizable sidebar

Added the shared shadcn Resizable component backed by react-resizable-panels
4.15.0. Both console sidebars default to 240px and accept pointer/keyboard
resizing within 220–360px. Mobile retains the drawer and aligned desktop footers
remain intact. Both frontend typechecks, 29 UI unit tests and all 27 production
browser journeys passed, including drag bounds, keyboard resizing and mobile
navigation. Runtime checks passed. UI image `ed2d117d2f8c` rebuilt and deployed;
readiness returned HTTP 200.
