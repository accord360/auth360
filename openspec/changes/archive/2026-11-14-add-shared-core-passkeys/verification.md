# Shared-core passkeys: implementation and verification

The November 14 closure record at the end supersedes earlier pending gate and
handoff statements. Earlier dated results remain historical evidence.

The original validation below was recorded 2026-11-09–10; see the dated runtime
follow-up at the end for subsequent deployment and gateway corrections.
The implementation is available for review in this checkout.
No commit, push, live deployment, live environment edit or non-fixture database
migration was performed. Existing Sales Genie and platform/customer runtime data
were not used as test fixtures.

## Delivered behavior

- Shared domain ceremony bindings and distinct passkey session evidence; bounded
  application orchestration; pinned `webauthn-rs` 0.6.2 verification with exact
  RP/origin, top-level, challenge, UP/UV, ownership, algorithm, backup and counter
  checks. Serialized verifier state stays server-side; vendor crypto logging is
  suppressed only during its synchronous verification calls.
- Schema 38 scopes handles, credentials, ceremonies, enrollment/action/recovery
  flows, recovery-code verifiers and evidence with composite ownership constraints.
  RP/origin and persistent proof-key identity are pinned before serving traffic.
- Password-free signup and invitation acceptance; native confirmed email proof;
  staged first key and one-time saved-kit acknowledgment before activation.
- Fresh-password and action-bound fresh OIDC enrollment for existing accounts;
  existing UV passkey proof for backup enrollment and management. Ordinary recent
  external login is insufficient for enrollment; signed upstream `auth_time`,
  existing issuer/subject ownership and source session are rechecked.
- Identifier-first padded passkey login; separate normal session issuance after
  atomic audit. Per-directory and per-application requirements are enforced at
  session/consent/code/refresh/introspection/UserInfo boundaries.
- Safe metadata, rename/remove, backup setup and one-time kit rotation. Last-key
  decisions resolve current admitted applications and usable alternate methods
  inside the existing serialized security transaction. Mutations revoke affected
  online authority and queue non-authorizing notices.
- Recovery requires one unspent reserved offline code plus a confirmed independent
  existing-email proof. Replacement authority is restricted and browser-bound.
  Final activation retires old keys/kits, revokes sessions/families, queues a
  notice and requires fresh replacement-key sign-in. Password reset cannot create
  a first password for a passkey-only account.
- Seventeen explicit API operations, generated TypeScript/catalog, native hosted
  signup/login/enrollment/management/recovery, isolated fixed CSP-hashed browser
  controller, policy preview/apply UI and setup/threat-model/example guidance.

## Executed checks

| Check | Observed result |
| --- | --- |
| `cargo fmt --all --check` | Passed |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | Passed; final test-only additions rechecked |
| `cargo test --locked --workspace` | Passed, including shared signed-credential/orchestration tests and existing workspace regressions; environment-gated ignored suites remain ignored by this command |
| `cargo test --locked -p customer-identity-adapters --test postgres -- --ignored` with explicit `CUSTOMER_TEST_DATABASE_URL` | All 53 passed |
| Focused passkey HTTP invitation, recovery/removal race and expiry-cleanup tests after their final test additions | Passed |
| Six core/customer crates: `RUSTDOCFLAGS='-D warnings -D missing_docs' cargo doc --locked --no-deps --document-private-items ...` | Passed |
| `vp run customer-contracts:generate` | Passed; OpenAPI and TypeScript regenerated |
| `vp run customer-contracts:check` and `vp run customer-contracts:coverage` | Passed |
| `python3 scripts/test-customer-api-contracts.py` | Two tests passed |
| `python3 scripts/customer-ui-catalog.py` | Generated typed dispatch and native operation mapping |
| `vp run typecheck` | All three UI applications passed |
| `vp test run --project customer-ui` | 97 tests in 15 files passed |
| `vp run --filter @auth360/customer-identity-ui build` | Passed; existing bundle-size/directive warnings remain |
| `uv run scripts/customer-ui-smoke.py` against built API/UI | All 31 browser journeys passed; includes three passkey journeys and existing management/customer/OAuth/agent/theme/context regression journeys |
| Focused `CUSTOMER_UI_TEST_GREP=passkeys uv run scripts/customer-ui-smoke.py` after final native-input guards | All three passed |
| Built browser runtime checks | Restart/keyring continuity, API outage/readiness, collector outage, missing production key, asset/log secret canaries passed |
| `uv run scripts/customer-protocol-smoke.py` | Independent registration/consent/signature/PKCE/refresh/UserInfo/logout journey passed |
| `python3 scripts/test-customer-ui-mount.py` | Standalone and managed mount-path checks passed |
| `python3 scripts/test-platform-compose.py` | Fixed template, vault opt-in/isolation and managed local RP/origin checks passed |
| Standalone `docker compose ... config --quiet` using the example environment | Passed without starting services |
| Ruff lint/format for changed Python automation | Passed after formatting three changed scripts |
| `vp check` on all 14 changed TypeScript/TSX files | Passed without warnings |
| `vp check --no-fmt` repository-wide | No errors; two existing floating-promise warnings in unchanged platform tests |
| `openspec validate add-shared-core-passkeys --strict` | Passed |
| `git diff --check` and relative links in 23 changed Markdown files | Passed |

The browser passkey journey creates an account without a password, saves its kit,
adds a separate virtual authenticator, rotates codes, loses both original
virtual authenticators, verifies code plus email, creates a replacement, and
signs in freshly. An independent relying application then verifies signature,
issuer, audience, nonce, PKCE and organization context and exercises refresh and
UserInfo under a passkey requirement. Separate journeys enroll existing password
and external-only accounts without removing/adding passwords unintentionally.
Native-page tests check foreign-browser denial, GET email scanner safety, public
options only, CSP hashes, and password/duplicate-field injection rejection.

PostgreSQL tests exercise audit rollback before key activation/session issuance,
recovery-proof spending and recovery replacement; failed transactions cannot
consume proofs, update counters, revoke old access or emit notices independently.
Concurrent recovery completion has one winner; simultaneous removals preserve a
usable key. Expired ceremonies clear state, abandoned staged keys/kits retire,
and code reservations release without spending the code or deleting audit.

## Existing repository-wide check failures

`vp check` still fails its formatting gate in these unchanged files:

- `apps/auth360-ui/src/features/sign-out-dialog.tsx`
- `apps/auth360-ui/src/server/platform-boundary.test.ts`
- `apps/auth360-ui/src/server/platform.server.ts`
- `apps/auth360-ui/src/server/status.server.tsx`
- `apps/customer-identity-ui/src/server/hosted-login.test.ts`
- `apps/customer-identity-ui/src/server/security/cookies.server.ts`
- `apps/customer-identity-ui/src/server/security/cookies.test.ts`
- `apps/customer-identity-ui/src/server/security/mount-request.test.ts`
- `infra/platform/gateway/server.mjs`

These files have no changes in this passkey diff. Task 7.3 remains unchecked
because the literal repository-wide `vp check` gate is not green. The changed
files' format/lint/type checks, full typecheck, unit tests, production build and
browser checks passed. This record does not turn an existing failing gate into
a passing result.

## Device and deployment limits

Real Touch ID/Face ID, Windows Hello, Android, roaming hardware keys and synced
passkey-manager recovery were not manually exercised. Virtual authenticators
prove the browser/protocol integration, not biometric hardware, attestation,
cloud synchronization or availability of a user's backup. UP/UV are verified
facts; the service does not claim an observed biometric modality or standardized
new `acr` level. Already issued offline JWTs retain their documented expiry;
immediate revocation guarantees concern online validation and refresh.

All database/browser fixtures used randomly named databases in the task-owned
`auth360-passkey-fixture-20261109` PostgreSQL container. Harnesses terminate their
own listeners and drop their generated databases. Production image builds use
separate review-only tags and do not replace running images/containers. Both production images built successfully: `auth360-passkey-api-check:20261110`
and `auth360-passkey-ui-check:20261110`. These review-only tags do not replace any
running service. The task-owned disposable PostgreSQL container was removed after
all fixture checks finished. No global container/image/volume cleanup was used.


## Handoff state

Implementation and automated behavioral acceptance are complete. The OpenSpec
change remains unarchived. Task 7.3 is deliberately open for the pre-existing
repository-wide formatting gate described above; its other requested checks
passed. Real-device checks remain explicitly unrun. This is reviewable source
and built-artifact validation, not a live rollout or a claim of hardware/passkey-
manager certification.

## Main gateway follow-up — 2026-11-14

Following the explicitly authorized disposable customer reset, reviewed passkey
API/UI images were deployed at the original main gateway mount. The preceding
no-live-deployment statements describe the original November 9–10 validation.

Manual password enrollment exposed a missing gateway cookie family: password
verification succeeded, but the gateway discarded `customer_passkey_*` cookies,
so registration had no restricted grant and requested another sign-in. Fresh
sign-in did not resolve the issue. Earlier standalone and managed UI mount tests
did not exercise the actual gateway cookie allowlist.

Added that family to the shared request/response allowlist, retaining deployment
path and Domain rejection. The real HTTP gateway regression reproduces the
failure before the fix and passes afterward, including cookie rotation,
platform-credential stripping, and invalid-path/Domain rejection. Both gateway
tests and focused formatting/lint checks passed. The gateway image was rebuilt
and deployed alone; its container is healthy and the public live endpoint returns
`alive`. No further account, password or database changes were made for this fix.
After that correction, the user reported successfully creating a real passkey
and signing in at the original main mounted deployment. This is user-reported
manual evidence, not an automated or independently observed device test. Device
model, biometric modality, roaming/synchronization and cross-device recovery
were not established by that report.

## Administrator Authentication methods follow-up — 2026-11-14

The user then reported that Identity providers did not reveal how to enable
passkeys. The accepted next UX is a dedicated Authentication methods page with a
direct sidebar entry for the selected directory, not controls left in Directory
settings. Allow passkeys and Require passkeys remain separate; current scoped
preview/apply, revisions and lockout checks remain authoritative. External sign-in
configuration retains its existing page with contextual navigation. Only supported
methods appear, and effective settings govern hosted signup/login.

The linked [plan](../2026-11-14-add-directory-authentication-methods/proposal.md), design,
spec and tasks cover this pending implementation, including password allowance
through the existing policy owner. No feature implementation, migration or
service update for that page is claimed in this planning follow-up. The original
implementation-complete handoff above predates this new scope. Tasks 8.3–8.5
remain open. Platform-auth adoption and internal platform/customer integration
are explicitly deferred. Existing customer accounts, real passkeys and changed
administrator password must be preserved; no further resets or extra stacks.


## Authentication methods delivery and preview refinement — 2026-11-14

The linked [implementation/verification record](../2026-11-14-add-directory-authentication-methods/verification.md)
now records the completed dedicated sidebar page, schema-39 password allowance,
API/hosted enforcement, existing safe policy owner, scoped read/edit permissions
and data-preserving main rollout. Follow-up tasks 8.3–8.6 are complete; task 7.3
remains open for eight unchanged formatting failures. Earlier statements that the
methods page was pending describe the preceding planning handoff.

The user's reported preview mismatch led to a structured Current/Proposed review
with highlighted changes, separate impact/blockers, hidden reviewed scope/revision,
no directory Client id input and no native directory switcher. The final mounted
regression confirms previously allowed passkeys remain Disabled through review,
Back to edit and apply, then disappear from hosted login/signup while passwords
remain available. The exact prior live interaction's root cause was not observed;
the generic directory preview GET is now consolidated into the dedicated editor.
No main policy was changed for testing. All current data/credentials/passkeys and
RP/key configuration were preserved. Platform-auth adoption/internal integration
remain deferred.


## Actionable application blockers and drafts — 2026-11-14

The linked [follow-up evidence](../2026-11-14-add-directory-authentication-methods/verification.md#actionable-blockers-and-unsaved-state-correction--2026-11-14)
records actual named/scoped application dependencies, prominent disabled Apply,
an application requirement editor using existing policy preview/apply, and explicit
saved versus unsaved state. New PostgreSQL, UI and mounted gateway regressions
verify permissions, exact blocker links, deliberate app-only changes and no saved
policy/revision mutation from editing, preview or Back to edit. Main deployment
preserved Sales Genie's true requirement/revision and directory policy/revision;
no automatic resolution was performed. Task 8.7 is complete. Platform-auth and
internal integration remain deferred; original task 7.3 still reflects the existing
formatting gate, not a new passing result.


## Native console layout correction and closure assessment — 2026-11-14

The linked methods evidence records the strict-CSP panel-sizing cause, CSS-only
fix, visual 1704px/390px confirmation checks, 33 passing browser journeys and main
UI deployment. User-authorized commit 42ca3b4 contains only that coherent layout
fix and independent regression. Broader feature source remains uncommitted.
Authentication methods archival was assessed and left pending its uncommitted
passkey policy/schema foundation; no accepted specs were synced or changes moved.
This passkey change remains active with task 7.3 accurately unchecked.

## Final closure — 2026-11-14

The user explicitly authorized completion, related commits and archival of both
this change and Directory Authentication methods. This supersedes earlier
no-commit/no-archive handoff restrictions; no push was requested or performed.

Task 7.3 is now complete. Corrected formatting in the eight previously unchanged
files in separate commit `5788ada`, and explicitly marked the two Node test-runner
promises as intentionally handled by the runner. Final `vp check` passes with no
formatting errors, lint errors, type errors or warnings. These are closure edits,
not retroactive claims that the earlier command passed.

Fresh checks executed on the closure source:

| Check | Actual result |
| --- | --- |
| `vp check` | Passed; all 404 formatted files and 367 checked source files, no warnings |
| `vp run typecheck` | All three applications passed |
| `vp test run --project customer-ui` | 106 tests in 17 files passed |
| `vp run --filter @auth360/customer-identity-ui build` | Passed; ordinary existing build warnings remain |
| Full `uv run scripts/customer-ui-smoke.py` | 33 journeys passed, including all three virtual-authenticator passkey journeys |
| Same built runtime fault/canary checks | Restart/replica cookie continuity, collector/API outage/recovery, missing production key, assets and logs passed |
| Mounted gateway fixture, authentication methods and existing-password passkey enrollment | Both journeys passed |
| Mounted gateway fixture, native existing-application registration | Passed; preserves client inventory, complete client metadata/revision and callbacks, with exact provider scopes and 600-second approval |
| `cargo fmt --all --check` | Passed |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | Passed |
| Workspace Rust tests with isolated `DATABASE_URL` | Passed: 461 tests; 61 environment-gated tests ignored in this invocation |
| Customer adapters ignored PostgreSQL suite with explicit test host | All 56 passed separately |
| Six core/customer crate rustdoc checks with warnings/missing-docs denied | Passed |
| Customer contract drift/coverage and two inventory unit tests | Passed |
| Standalone/managed UI mount checks | Both passed |
| Independent protocol browser smoke | Passed registration, consent/signature, PKCE, rotation, UserInfo and logout |
| Gateway HTTP regression and platform Compose checks | Both gateway tests and fixed-template/vault/passkey-origin checks passed |
| Changed Python automation Ruff lint/format | All seven files passed |

The added existing-application browser regression initially exposed its fixture's
missing mount prefix, then an assertion incorrectly applied to the hydrated
result dashboard rather than the native form. Corrected those test assumptions;
the final mounted run passed. An initial build invocation used the binary name
as a package name; the corrected package is `customer-identity-api-server`.
Local tool/listener permission failures were rerun with access to the existing
test environment; they are not represented as passing attempts.

All database/browser fixtures used randomly named databases on the pre-existing
`auth360-journey-tests` server (port 55442) and cleaned up temporary listeners and
databases. No live customer database was used as a fixture, reset or recreated.
The linked methods evidence retains visual/real-gateway acceptance for the
previously committed native layout correction `42ca3b4`.

On November 14 the user additionally reported, “I'm able to log in with the
passkey,” in the current Sales Genie/Passkey Playground test context. This is
user-reported successful sign-in, not an independently observed device test.
No device, authenticator, biometric modality, sync behavior or new recovery
coverage is inferred. The remaining physical-device matrix and real lost-device
recovery remain unrun compatibility coverage, explicitly distinguished from the
passed virtual-authenticator signup/enrollment/recovery tests. The approved plan
requires documenting available and unrun device coverage, not certifying every
device; there is no outstanding human acceptance prerequisite for archival.

### Related connected-service setup repair

During Gmail/Calendar configuration the console exposed only new-client agent
provisioning although the API already supported registering an existing eligible
application. Exposed **Register existing agent** through a native form reusing
exact service-scope/duration controls and the existing authenticated API. The BFF
retains CSRF, directory scope, agents/client/connector permissions and API
validation. No credential is generated or retrieved by this path. Unit rendering
and the mounted production browser regression cover it; the normal create-agent
journey remains in the passing full browser suite.

The user entered the same Google client secret directly into the separate Gmail
and Calendar configurations. Saved setup uses exactly Gmail compose/readonly/
openid and Calendar freebusy/readonly/openid, with separate 10-minute allowances
on the same existing Sales Genie application. Added the exact callbacks to the
same Google OAuth client without removing earlier callbacks. Updated only the
ignored backend connector settings and restarted the existing Sales Genie
listener; its in-memory sessions required fresh sign-in. No credentials or local
environment values enter these commits.

Calendar's first Google request saw redirect_uri_mismatch during propagation.
After reloading and confirming the exact persisted callback, a fresh actual
Sales Genie Connect Calendar journey reached Google's **Choose an account**
screen. Account choice/consent were left to the user. The user subsequently
reported Calendar working and Gmail enabled; this is not a claim of independently
verified Gmail token exchange or downstream provider execution. Current customer
UI pin is `sha256:be0acdba048b4e93ba8ee573529d92efc42e8a4b8f04ecbdabc57c7af5cd0ecf`;
the API pin is unchanged from the preceding rollout. No further deployment or
live policy/credential change was needed for closure.

### Archive outcome

Implementation and closure evidence committed as `8e1388b`; the formatting-only
cleanup is `5788ada` and the earlier layout fix remains `42ca3b4`. All six affected
main capabilities were synced and compared requirement-by-requirement, preserving
unrelated requirements and scenarios. Strict validation passed for all 69 main
specifications. Both completed changes were archived on November 14, 2026;
`openspec list` reports no active changes. No push or additional runtime change
was performed.
