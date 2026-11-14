# Authentication methods — implementation and verification

Recorded 2026-11-14. The original implementation and rollout record below predates
the final closure record at the end, which supersedes its pending commit/archive
assessment. Earlier validation and rollout results remain historical evidence.

## Delivered behavior

- Dedicated selected-directory Authentication methods page and direct sidebar
  entry in the Authentication group, placed before the long workspace group.
  Generic Directory settings and Identity providers guide users to this page.
- Passwords and Passkeys controls, separate Allow/Require passkeys, safe current
  status and operator readiness, existing scoped policy preview/apply, no duplicate
  policy engine or unsupported placeholders. External providers retain their page.
- Forward-only schema 39 defaults password allowance to true and preserves
  passwords, passkeys, existing policy and RP/key bindings. Existing policy inputs
  may omit allow_passwords to preserve saved state; client proposals cannot alter
  directory allowances. New current-policy GET uses directory.read.
- Complete proposed-method safety checks, stale-revision denial, transactional
  audit and session invalidation. Active customers and empty directories cannot
  lose all configured usable methods. Last-key/unlink checks count permitted
  passwords and usable external links, rather than stored-but-disabled methods.
- Password policy enforced on direct login/issuance, signup, invitation/challenge
  completion, recovery and first-password enrollment/change; centralized method
  evidence rejects disabled password authority online. Administrator authentication
  remains separate. Native hosted signup/login reflect effective API options.
- Native admin-shell review compares Current/Proposed values, highlights changes
  and separates impact/blockers. All reviewed apply fields are hidden; directory
  review has no client selector or directory switcher. Back to edit retains
  validated draft booleans. Bare directory preview GET returns to the dedicated
  editor rather than opening another generic form initialized from saved values.

## Executed checks

| Check | Actual result |
| --- | --- |
| cargo fmt --all --check | Passed |
| cargo clippy --locked --workspace --all-targets -- -D warnings | Passed after final Rust/test edits |
| DATABASE_URL pointed at the existing isolated test host; cargo test --locked --workspace | Passed; environment-gated ignored suites remain ignored here |
| CUSTOMER_TEST_DATABASE_URL set to the test host; customer adapters PostgreSQL ignored suite | All 55 passed, including preservation of adopted credentials across schema-38-to-39 upgrade |
| Focused authentication_methods_ PostgreSQL tests after adding delegate checks | Both passed; read-only GET, forbidden write, foreign-directory denial, no lockout and credential preservation |
| customer-contracts:generate/check/coverage and test-customer-api-contracts.py | Passed; two contract inventory tests |
| vp run typecheck | All three UI applications passed |
| vp test run --project customer-ui | 103 tests in 16 files passed after final preview changes |
| Focused formatting/lint/type checks on changed UI files | Passed without warnings |
| Customer UI production build and API/UI Docker builds | Passed |
| Complete production customer browser suite before the final preview refinement | All 32 passed, including new method controls and all three passkey journeys; runtime restart/key continuity, API/collector outage, secret canaries and logs passed |
| Mounted actual-gateway fixture: methods page plus password-to-passkey enrollment | Both passed |
| Final mounted methods regression after structured preview/scope refinement | Passed; Allowed to Disabled survives comparison, Back to edit and apply; saved API options and hosted login/signup omit passkeys; no editable client or directory selector |
| Gateway real HTTP cookie regression | Both tests passed, including invalid path/Domain rejection and platform-credential stripping |
| Ruff lint/format for modified Python fixture runners | Passed |
| git diff --check | Passed |

All fixtures use randomly named databases on the pre-existing test server and
terminate their temporary listeners. No new stack or published review port was
created. No real customer database was used as a test fixture. Visual review of
captured methods and comparison pages confirmed dashboard styling and legible
comparison columns. Real device creation/sign-in remains the user's earlier
reported evidence in the linked passkey verification, not an automated device test.

Initial development checks caught and corrected a readiness fixture still expecting
schema 38, a heading capitalization/duplicate-action issue, a gateway fixture
probing the wrong health URL and browser fixture ordering that consumed the
existing bootstrap test's one-time password state. Signup denial is intentionally
non-disclosing HTTP 200; the test verifies no account is created. A workspace test
invocation without DATABASE_URL failed; rerunning with the isolated test connection
passed. Final results above reflect corrected checks, not those failed attempts.

The user reported a Disabled-to-Allowed preview mismatch. The final mounted
regression confirms exact submitted/previewed/applied false values. A root cause
for that particular live interaction was not independently observed. The competing
generic directory preview entry and editable apply Client id were removed, and
current/proposed state is now explicit. No live policy was toggled for this test.

## Main-stack rollout and preservation

Restarted all existing main Auth360 Compose services as explicitly requested,
then brought them up in dependency order after database readiness. No reset,
volume removal, secret/key rotation or credential change occurred. Data-preserving
managed image-pin/manifest helpers installed these reviewed images:

- API: sha256:7e45aa084b5cdb1b6d172ec07d2767b85677b8e047759e80383e8b8d0fee3ab0
- Final UI: sha256:db07bd351f49a6f7868335ac3502d5f21a03044493816ac09c632d9590b10d6f

The customer API/UI/database/mail and platform services were checked healthy;
Jaeger is running without a configured Docker healthcheck. The worker resumed.
Mail's network namespace points at the current recreated customer API container.
The original customer schema is 39, with one customer and one active passkey still
present. Public options remain passwords allowed, passkeys allowed and passkeys
not required. Deployment did not apply a policy proposal or change those flags.

Original review URL:
http://localhost:3000/customer-identity/f7a73e63-c96d-40d2-bdfa-723ad908581a/admin/identity-directories/a8be1d69-efdd-4112-948b-1f7c91bece7d/authentication-methods

Authenticated live edits remain user-driven using the existing administrator
password. Automated authenticated acceptance used isolated mounted fixtures;
this does not claim inspection of the user's browser session. Reload the main
dashboard to obtain the updated UI. Platform-auth adoption, shared credentials,
account carryover and internal provisioning integration remain deferred.

## Existing repository-wide gate

vp check still fails formatting in eight unchanged files: the platform sign-out
dialog, platform-boundary/platform/status server files, hosted-login.test.ts and
security cookies.server/cookies.test/mount-request.test files. Focused changed-file
checks pass. The linked passkey task 7.3 remains open for this pre-existing gate;
this follow-up does not relabel that command as passing.


## Actionable blockers and unsaved-state correction — 2026-11-14

User testing found that a generic application-dependency warning made a blocked
preview appear to have no save action and offered no practical way to resolve it.
Implemented prominent **Changes cannot be applied** and disabled **Apply changes
— blocked**, with actual same-directory blocking application names and direct
links to their Application authentication section beside that action. The existing
consistency block remains authoritative. No application requirement is cleared
implicitly and no directory proposal commits on preview.

Policy preview now returns a bounded authorized list (100 names), total count and
client-read eligibility. Foreign/retired/non-requiring records are excluded; names
are withheld from directory delegates without clients.read, with guidance to an
application administrator. Larger results state incompleteness and link inventory.
The existing methods GET supports an optional scoped application selector under
clients.read. Application detail shows its saved passkey requirement and an
editable native safety-preview flow under clients.write. Route-query/body scope
must agree; app review/confirmation return to that same app. No migration needed.

The user also reported values appearing to change without saving. The regression
found no persisted policy mutation in editing/preview/navigation; this does not
claim independent observation of the user's prior interaction. Saved cards now
explicitly say **Saved authentication methods** and remain driven by API data;
form/query choices show **Unsaved changes** when different. Back to edit preserves
only the draft. API state and revision are compared before editing, after blocked
preview and after Back to edit. Only a successful Apply commits.

New validation executed for this correction:

- All **56** ignored customer PostgreSQL tests passed. New HTTP fixture checks
  actual blocker identity/count, same-directory filtering, retired/foreign
  exclusion, client-read redaction, foreign-app 404, forbidden client read,
  non-mutating blocked preview, and deliberate application-policy resolution.
- **105 UI tests in 17 files** passed, including escaped names/scoped links,
  disabled Apply and missing-permission presentation. All three app typechecks,
  changed-file lint/format checks, Rust fmt and warning-free workspace clippy passed.
- Full Rust workspace tests passed with the existing isolated test connection;
  environment-gated ignored suites remain ignored in that command and were run
  separately for customer persistence as stated above.
- Contracts generation/check/coverage and both contract inventory tests passed.
- Final production **mounted actual-gateway** methods journey passed: named Sales
  Genie fixture link, visible disabled Apply, current requirement unchanged on
  preview, editable same-app requirement, scoped review/apply, then safe directory
  disablement and hosted visibility. Saved-card text and API state/revision remain
  identical through draft edits, blocked preview and Back to edit; unsaved labels
  remain visible. Visual capture confirms blocker names/actions are prominent.
- Production UI build and both Docker builds passed; git diff --check and strict
  validation of both active changes passed. The eight pre-existing repository
  formatting failures recorded above remain outside this correction.

Deployed only to the original main customer mount using maintained image-pin and
manifest procedures, resumed worker and checked all 13 main services running
(healthy where configured). Customer mail shares the recreated API's network
namespace. The live API serves the new blocker metadata contract; gateway is 200.
Final running images for this follow-up:

- API: sha256:3bac4ffe7b7221ac75645140475b441eed6087c395e269ed2a54e95a094dff37
- UI: sha256:9ba17383a28969e706560f60c77f387f3d08b1788a35b4a12d2e9fa8e34d5243

Read-only verification before/after deployment confirmed real Sales Genie
`711658d3-35e5-482c-9853-ee7d2c1fb2d3` still requires passkeys at revision 3.
Directory policy remains passwords allowed, passkeys allowed, passkeys not required
at revision 3. No data, app registration, credential, key or saved policy was
changed by the rollout. No resets, new review ports, extra stacks, commits or
pushes. Authenticated acceptance used isolated fixtures; the user's live browser
session/credentials were not inspected. Reload the main dashboard for this update.


## Native confirmation responsive layout — 2026-11-14

Reproduced the user's wide-screen issue in the actual mounted confirmation flow:
at a 1704px viewport, the header stopped at x=956 rather than filling the workspace.
Native documents prohibit inline styles under strict CSP and do not hydrate the
resizable-panel sizing code. The panel wrappers therefore needed CSS sizing of
their own; changing only the inner main content would not fix header/footer.

Added stylesheet fallbacks for wrapper minimum widths, a 240px desktop sidebar
basis, a growing remaining workspace and full-width workspace content. Hydrated
panels retain their measured inline sizes; CSP and authentication behavior are
unchanged. Verified the real confirmation visually at 1704×960 and 390×844 and
asserted full-width aligned header/footer, visible return link and no horizontal
overflow. Added an independent shared-shell regression rendered with strict CSP
and no scripts so it does not require the uncommitted authentication-methods
feature. The real methods journey also checks wide/narrow confirmation geometry.

Executed: focused changed-file checks, all three app typechecks, 105 UI unit tests,
production UI build, two mounted gateway layout/method journeys and the complete
33-journey customer browser suite. All passed. Runtime restart/key continuity,
API/collector outage, secret-canary and log checks also passed. The new regression
reproduced the failure before the fix. Visual captures confirm corrected width and
mobile wrapping. No Rust/schema/authentication changes were needed.

Deployed UI image sha256:a13f1f4b3617507538964e51ae7ced3b716f8629fafd94b0a9c55519baf6c207
through maintained main-stack image pins. Customer API remains on the preceding
reviewed image; main services are healthy and the worker resumed. No data/policy,
credentials or RP/configuration changes, reset or extra stack/review port.

User then explicitly authorized a commit. Commit `42ca3b4` contains only the shared
stylesheet fallback and independent native-console layout regression (two files).
It excludes the broader uncommitted Authentication methods/passkey implementation.
No push. Existing source/tasks/evidence remain in this checkout.

### Archive assessment

The user requested assessing archive after completing the fix. Both active changes
validate strictly, and Authentication methods implementation acceptance is complete.
Archival was not performed: its schema-39 migration depends on the still-uncommitted
schema-38 passkey migration, and its policy implementation extends the untracked
shared passkey policy module. The broader passkey change still has task 7.3 open
for the previously recorded repository-wide formatting gate. A separate archival
commit now would not include the implementation/dependency foundation needed to
review that accepted feature from Git. This is a dependency/coherent-commit
assessment, not a claim that OpenSpec itself prohibits archiving uncommitted work.
No main specs were synced and neither active change was moved or falsely closed.

## Final closure — 2026-11-14

The user authorized the related implementation commits and archival of both this
change and its shared-core passkey foundation. The previous dependency and
formatting blockers are resolved. The [passkey closure record](../2026-11-14-add-shared-core-passkeys/verification.md#final-closure--2026-11-14)
contains fresh evidence: warning-free `vp check`, three application typechecks,
106 UI tests, production build, 33 full browser journeys, two mounted methods/
enrollment journeys, the native existing-application regression, workspace Rust
checks/tests, all 56 Customer Identity PostgreSQL tests, strict rustdoc checks,
contract checks, protocol smoke and gateway/template checks. Only the separately
listed environment-gated suites remain ignored in the ordinary workspace command.

The user's new successful passkey sign-in report is recorded as manual acceptance
in the current Sales Genie/Passkey Playground context without device claims.
Virtual-authenticator signup/enrollment/recovery provide automated evidence;
unrun hardware/sync coverage remains explicitly documented, not falsely passed.
The already committed CSS layout correction `42ca3b4` remains separate.

Closure preserves the live directory, accounts, passkeys, Google credentials,
Gmail/Calendar configuration and Sales Genie application. Local rollback snapshots
from the setup UI upgrades were retained outside the source tree. No reset,
credential rotation, new application, push or additional live policy change was
performed. Both accepted deltas are ready to sync and archive with their coherent
implementation rather than archiving ahead of uncommitted dependencies.

### Archive outcome

Implementation and closure evidence committed as `8e1388b`; the formatting-only
cleanup is `5788ada` and the earlier layout fix remains `42ca3b4`. All six affected
main capabilities were synced and compared requirement-by-requirement, preserving
unrelated requirements and scenarios. Strict validation passed for all 69 main
specifications. Both completed changes were archived on November 14, 2026;
`openspec list` reports no active changes. No push or additional runtime change
was performed.
