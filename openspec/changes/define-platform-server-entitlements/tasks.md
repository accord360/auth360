# Tasks

Implementation was explicitly authorized. Checkboxes are backed by verification.md; production mapping/policy activation and commercial decisions remain explicit gates.

## 1. Review and sponsorship slice

- [x] 1.1 Review the proposed one-retained-server Free baseline, sponsoring-account boundary and retained lifecycle; record acceptance or revise proposal/specs/design before implementation, with all commercial and rollout decisions assigned a disposition.
- [x] 1.2 Add forward account/sponsor/charge/reservation schema and deterministic new-workspace sponsorship; verify first-login races, Personal/team aggregation, immutable sponsor, member/Owner changes and creator disablement using disposable PostgreSQL fixtures.
- [x] 1.3 Build a read-only existing-resource inventory/backfill preview and idempotent reviewed mapping process; verify ambiguous team histories block new admission, all retained/retired resources are accounted for and no resources or endpoints are changed.
- [x] 1.4 Document sponsorship, unresolved mapping handling and migration/backfill in the platform adapter/API guides and linked runbook; verify mapping output and documented commands against disposable fixtures without touching existing customer databases.

## 2. Account-wide create admission slice

- [x] 2.1 Add versioned Free/Paid policy configuration and audited trusted administrative assignment, with finite Paid limits above one and no browser-assigned plans; verify invalid/missing policies fail closed and assignment cannot be performed by ordinary workspace roles.
- [x] 2.2 Integrate shared account policy with authorized create/idempotency and existing capacity/profile reservation in one transaction using consistent locks; verify same-key replay at limit, payload conflict, cross-workspace/actor final-slot races, rollback and ownership races never oversubscribe or partially reserve.
- [x] 2.3 Expose bounded entitlement-versus-capacity error contracts and safe workspace summary; verify Free first/second creation, configured Paid additional creation, unavailable Workforce, unknown product, invalid input, foreign resources and current-role denial with HTTP tests and generated client drift checks.
- [x] 2.4 Update `docs/platform-api.md`, platform API README and example entitlement configuration with scope, reason codes and independent capacity bounds; verify `vp run platform:contracts:check` and that no published price, numeric paid promise or new billing endpoint is implied.

## 3. Worker and retained lifecycle slice

- [x] 3.1 Enforce reservation and current policy before first effects in both Compose and Kubernetes workers, retaining existing authority/lease/fence checks; verify policy changes, deterministic excess queued holds, worker-version cutover and delayed execution cannot bypass admission.
- [x] 3.2 Preserve one reservation across retry, crash recovery, stop/start, failure and retained retirement; verify partial effects, expired leases, over-limit legacy accounts and downgrade recovery preserve data and never charge a second slot.
- [x] 3.3 Implement audited operator-only verified no-effect cancellation/failure release with fencing and idempotent tombstones; verify stale workers cannot create after release, repeated release cannot grant extra slots and retained profiles/storage are never freed by status alone.
- [x] 3.4 Update local/public worker runbooks and retention documentation for counted states, cancellation limits and recovery; verify procedures distinguish plan quota from retained Kubernetes custody and contain no new purge or automatic replacement behavior.

## 4. Allowance and upgrade experience slice

- [x] 4.1 Add SSR/BFF summary consumption and a reusable entitlement-owned panel to workspace and provisioning decision points; verify scope/count/limit/remaining parity with API admission for Free, Paid, over-limit, collaborator and unavailable-summary states, without leaking other workspace identities.
- [x] 4.2 Replace generic 429 mapping with actionable entitlement/capacity/permission/product reasons and stale-summary refresh; verify a race consuming the final slot refreshes counts, preserves non-secret form input and offers no misleading capacity upgrade.
- [x] 4.3 Add a configured non-purchasing upgrade-information/request destination and truthful unavailable fallback; verify only an authorized sponsoring-account operator path can change plans and no checkout, charge, message send, subscription or automatic provisioning occurs.
- [x] 4.4 Update platform UI/API guides with plain Free capabilities, configurable Paid benefits and the upgrade process; verify the companion onboarding change embeds this component and no hardcoded duplicate policy or invented support address/commercial term exists.

## 5. Cutover and integrated acceptance

- [ ] 5.1 Produce reviewed sponsor mappings, over-limit report, exception decisions, operator policy values and upgrade destination before enforcement activation; verify unresolved scopes fail closed for new creation and all existing deployments remain preserved.
- [x] 5.2 Rehearse migration, worker drain/fencing, API/worker/UI version order and rollback in disposable fixtures; verify old workers cannot admit around policy and rollback preserves ledger, data, secrets and endpoints while new creation can be paused.
- [x] 5.3 Load the project validation skill; run `cargo test --locked -p auth360-platform-domain`, appropriate platform-adapters unit and PostgreSQL/HTTP concurrency suites (including ignored database cases with `PLATFORM_TEST_DATABASE_URL`), Kubernetes admission fixtures, `vp run platform:contracts:check`, `vp run --filter @auth360/platform-ui typecheck`, `vp run --filter @auth360/platform-ui build`, relevant `vp test run` cases, `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `git diff --check`; record exact results and unexecuted cases, using no production purchase or unrequested server.
- [x] 5.4 Run `openspec validate define-platform-server-entitlements --strict` and compare API/UI/worker evidence against all scenarios and the active k0s/companion boundaries; verify Workforce remains unavailable and commercial/rollout decisions are not mistaken for implemented commitments.

## Workflow follow-up

- After implementation review and recorded acceptance, sync/archive with the matching workflow. Payments or Workforce enablement require their own approved scope; this change does not authorize purchases, product-server creation or production deployment.
