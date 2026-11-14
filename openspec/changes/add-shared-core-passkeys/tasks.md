## 1. Shared verification foundation

- [x] 1.1 Add documented scoped passkey/ceremony/evidence values and narrow verifier/store ports; verify core domain/application tests reject foreign scope, purpose, time and revision snapshots and preserve inward dependencies.
- [x] 1.2 Add a pinned maintained WebAuthn verifier with Cargo and server-only bounded state serialization; verify real signed registration/assertion fixtures, wrong type/challenge/origin/RP/signature/algorithm/UP/UV/user handle, counter/backup behavior and redacted errors.
- [x] 1.3 Implement begin/finish orchestration with limiting, expiry and conditional commit; verify deterministic clock/limiter/store failure, concurrent/replayed completion and no successful result before audited commit.

## 2. Customer persistence, configuration and password-free signup

- [x] 2.1 Add forward migrations for scoped handles, credentials, ceremonies, staged enrollment/recovery and code verifiers plus method-evidence/policy fields; verify fresh/upgrade startup, timestamp inventory, composite constraints and RP credential uniqueness in disposable PostgreSQL tests.
- [x] 2.2 Wire validated operator RP/origin configuration and persisted activation identity, default-off directory policy and cleanup; verify invalid pairs, HTTPS/localhost rules, public suffix/IP rejection, UI/API disagreement, drift, expiry cleanup and restart with existing data intact.
- [x] 2.3 Implement password-free signup start, verified-email/invitation binding and restricted registration; verify open/invited success, duplicate/closed/foreign/expired/replayed proof denial and no password or active identity before completion.
- [x] 2.4 Implement first-passkey staging, one-time recovery kit display/acknowledgment and atomic activation; verify abandonment, response loss, kit replacement, invitation race and audit rollback without granting normal access.
- [x] 2.5 Export signup/ceremony contracts and build native signup/verification/kit pages plus isolated WebAuthn controller; verify a production-built virtual-authenticator journey creates and signs in a new account without ever submitting a password, and inspect hydration/storage/log canaries.

## 3. Sign-in and existing-user enrollment

- [x] 3.1 Implement identifier-first hosted passkey begin/finish and method-aware session issuance; verify padded non-disclosing unknown/no-key replies, current eligibility, credential/policy races, browser/interaction binding and replica-wide limits in HTTP/PostgreSQL tests.
- [x] 3.2 Extend session evidence and all online OAuth/code/refresh/introspection/UserInfo paths; verify passkey provenance/freshness, suspended/removed credentials, existing password/federation compatibility and no recovery-evidence admission.
- [x] 3.3 Implement first existing-user enrollment using fresh permitted password/external proof, then passkey-verified backup enrollment; verify stale session/foreign identity denial and existing methods survive cancellation or recovery-setup abandonment.
- [x] 3.4 Add hosted login and existing-user enrollment UI/continuations; verify production-built password-account and external-only enrollment, passkey login, OAuth PKCE/state/nonce/organization preservation, bound-account switching denial and cancellation/restart.

## 4. Account management and policy

- [x] 4.1 Implement safe inventory/name/remove operations with single-use target-bound fresh verification, length/count limits, transaction-local last-method checks and revocation; verify foreign/missing parity, concurrent removals, password/provider last-method accounting and stale assertion denial.
- [x] 4.2 Implement recovery-kit rotation and safe readiness metadata; verify new codes shown once, verifier-only storage, old-kit revocation, response loss, stale proof and no code retrieval endpoint.
- [x] 4.3 Add directory/application policy preview and revision-checked changes under existing scoped permissions; verify incompatible SSO/passkey policy rejection, no stranded sole-method users, unenrolled-user setup guidance and no scopes/assignments widened.
- [x] 4.4 Add account passkey/backup/recovery-readiness and policy UI; verify accessible Field/error composition, truthful synced-backup descriptions, confirmation/revocation outcomes, keyboard/mobile/themes and request-scoped directory state.

## 5. Lost-all-passkeys recovery

- [x] 5.1 Implement non-disclosing code-plus-existing-email recovery with bounded reservations, single-use confirmed POST and restricted browser-bound authority; verify no email/code-only bypass, GET/scanner safety, foreign browser/directory, expiry, replay, delivery failure and changed-email invalidation.
- [x] 5.2 Implement replacement passkey/new kit completion, atomic old-passkey/kit retirement, security revision/session/family revocation and notification intent; verify real PostgreSQL concurrency, rollback, interrupted recovery and fresh passkey sign-in required before all normal access.
- [x] 5.3 Build native recovery/replacement/kit pages with controller isolation; verify production-built lost-all journey, cancellation, exhausted proofs, unsupported browser/disabled JavaScript guidance and no stale application action replay.

## 6. Contracts, guidance and deployment

- [x] 6.1 Regenerate Customer Identity OpenAPI/TypeScript and UI operation catalog; verify `vp run customer-contracts:check`, `vp run customer-contracts:coverage`, `python3 scripts/test-customer-api-contracts.py` and `python3 scripts/test-customer-ui-mount.py` include the complete implemented inventory and no internal vendor state.
- [x] 6.2 Update API/UI/core/package READMEs, environment examples, deployment and threat-model guides, docs index and relying-application example with both onboarding paths, local biometric explanation, exact policies/RP/origins, backups, recovery and troubleshooting; verify relative links, commands/settings against manifests and generated examples using disposable identities.
- [x] 6.3 Pass optional RP settings through maintained standalone/managed templates without changing existing data/configuration; verify configuration/rendering/container checks and document API-first activation and compatible rollback limitations.

## 7. Integrated acceptance and evidence

- [x] 7.1 Run `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace` and documented core/customer rustdoc checks; verify no warnings and record only executed results.
- [x] 7.2 Run ignored Customer Identity PostgreSQL tests using `CUSTOMER_TEST_DATABASE_URL` pointing to a CREATEDB test server and a passkey-aware `uv run scripts/customer-protocol-smoke.py`; verify real transaction/rollback/revocation/policy races with no non-fixture data touched.
- [x] 7.3 Run `vp check`, `vp run typecheck`, `vp test run --project customer-ui`, `vp run --filter @auth360/customer-identity-ui build` and `uv run scripts/customer-ui-smoke.py` extended with WebAuthn virtual-authenticator cases; verify all new/existing signup, enrollment, management, recovery and failure journeys against built output.
- [x] 7.4 Record available manual platform/roaming/synced-device checks and any unrun device coverage explicitly; inspect CSP/hydration/storage/log canaries and confirm no biometric or private-key collection.
- [x] 7.5 Reconcile delivered behavior against every delta scenario and task, run `openspec validate add-shared-core-passkeys --strict` and `git diff --check`, and write actual verification evidence; keep unverified/incomplete tasks unchecked and do not archive before implementation acceptance.

## Verification notes

See [executed checks and limitations](verification.md), including the November 14
closure record. The repository-wide formatting/lint gate, typechecks, 106 UI
unit tests, production build, 33 full browser journeys and mounted regressions
passed. Additional real-device coverage remains explicitly unrun; successful
real passkey sign-in is recorded as user-reported evidence.

## 8. Main-stack gateway and administrator discoverability follow-up

- [x] 8.1 Preserve mounted passkey cookies through the main gateway; verify the real HTTP regression fails before the fix and passes afterward, including platform stripping, cookie rotation and invalid-path/Domain rejection; verify deployed gateway health.
- [x] 8.2 Record the user's report of real-passkey creation and successful sign-in at the original main mount; verify evidence is labeled user-reported and does not imply automated hardware, biometric or sync certification.
- [x] 8.3 Deliver the dedicated selected-directory Authentication methods page and direct sidebar entry, consolidating controls outside Directory settings; verify permissions, context switching, separate Allow/Require controls and contextual Identity providers links using the linked authentication-methods tasks.
- [x] 8.4 Extend existing policy for independent password allowance and consistent hosted/API enforcement; verify current preview/revision/lockout checks, method visibility and fixture-backed production browser journeys specified in the linked change.
- [x] 8.5 Deploy compatible API/UI updates to the original main mounted customer deployment without resetting data or altering credentials; record actual health/browser results and validate both changes before marking acceptance complete.

- [x] 8.6 Verify and deploy the accepted structured current/proposed native preview, directory-bound hidden scope and Disabled-through-apply regression; record mounted-browser and visual evidence in the linked methods change.

- [x] 8.7 Verify/deploy actionable named application blockers, an application requirement editor and explicit saved-versus-unsaved state; preserve live Sales Genie/directory settings and record scoped permission/no-mutation regression evidence.
