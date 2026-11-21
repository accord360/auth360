## 1. Extend the existing directory method policy

- [x] 1.1 Add the forward-only default-enabled password allowance and schema inventory; verify fresh/upgrade fixture migrations preserve existing password/passkey data and flags.
- [x] 1.2 Extend existing policy read/preview/apply contracts and authorized handling; verify optional-field compatibility, directory/client validation, scoped denial, stale revisions, audit rollback and persisted status in HTTP/PostgreSQL tests.
- [x] 1.3 Extend transactional method safety and last-method removal/unlink checks; verify password-only, passkey-only, external-only, mixed and empty-directory cases, application requirements, operator readiness and concurrent changes cannot strand active customers.

## 2. Enforce policy and project hosted options

- [x] 2.1 Enforce password allowance at signup, invitation, authentication, setup/recovery and transaction completion; verify direct API calls and in-flight changes cannot create forbidden password authority while re-enablement preserves credentials.
- [x] 2.2 Update current online session/code/refresh/introspection/UserInfo policy admission; verify old password evidence is denied after disablement while permitted passkey/external flows and administrator authentication remain functional.
- [x] 2.3 Extend public options and native hosted signup/login/interaction forms, copy and links; verify both-enabled, password-disabled, passkey-required, signup-closed and dependency-outage cases without hydration or secret exposure.
- [x] 2.4 Regenerate API contracts and UI operation catalog; verify `vp run customer-contracts:check`, `vp run customer-contracts:coverage` and `python3 scripts/test-customer-api-contracts.py` pass.

## 3. Deliver directory administration

- [x] 3.1 Add the mount-aware Authentication methods route, permission-derived sidebar entry and safe read projection; verify read-only/edit permissions, foreign/missing directories, directory switching and unavailable-read SSR cases.
- [x] 3.2 Build Passwords/Passkeys controls with separate Allow/Require choices and current preview/apply confirmation; verify keyboard/mobile/theme presentation, stale revision feedback, truthful blockers and successful refresh after save.
- [x] 3.3 Replace generic settings passkey controls with contextual navigation and link Identity providers in both directions; verify no duplicate controls, unsupported placeholders or provider configuration duplication.

## 4. Validate and make reviewable

- [x] 4.1 Add fixture-backed production browser journeys for navigation, safe method enable/disable, hosted visibility, lockout refusal and mounted gateway continuity; verify existing customer passkey signup/enrollment/login/recovery and gateway cookie tests remain passing without using live customer data as fixtures.
- [x] 4.2 Run relevant Rust formatting/clippy/tests, PostgreSQL fixtures, focused UI checks, `vp run typecheck`, `vp test run --project customer-ui`, customer UI build, focused browser journeys and `git diff --check`; record actual results and unavailable checks explicitly.
- [x] 4.3 Update app/package documentation and passkey guide; verify relative links and commands and document method allowance versus requirement, provider relationship, session effects and compatible rollout.
- [x] 4.4 Build reviewed API/UI images and update only the original main managed deployment using maintained image-pin/manifest procedures; verify health and original mounted admin entry without changing policy, data, RP, keys or credentials and record any authenticated checks left for the user.
- [x] 4.5 Reconcile source and evidence with both this change and the active passkey change; run strict OpenSpec validation for both, keep unverified tasks unchecked and do not commit/push/archive without request.


## 5. Accepted preview presentation refinement

- [x] 5.1 Replace raw preview paragraphs and editable scope with a Current/Proposed comparison in the native admin shell, highlighted changes and separate impact/blockers; verify SSR, hidden directory/revision proposal fields and visual capture.
- [x] 5.2 Preserve Disabled passkeys through preview, Back to edit and apply; verify the mounted browser regression checks both saved API state and absence of hosted passkey links, then deploy the reviewed UI on the original main stack without changing live policy.

See [executed validation and deployment evidence](verification.md). The unrelated repository-wide formatting gate remains explicitly recorded.


## 6. Actionable blockers and saved-state correction

- [x] 6.1 Add authorized same-directory blocker identities/count to existing policy preview; verify actual/foreign/retired filtering, permission redaction and no mutation with PostgreSQL HTTP tests.
- [x] 6.2 Show prominent named blocker links and disabled Apply; expose application requirement editing through the existing scoped preview/apply and verify the mounted browser journey resolves only the fixture application's requirement.
- [x] 6.3 Distinguish saved cards from unsaved dropdown/query drafts; verify editing, preview and Back to edit preserve API state/revision and saved card text.
- [x] 6.4 Regenerate/check contracts, run relevant Rust/UI/browser checks, update docs/evidence, validate both OpenSpec changes and deploy reviewed images to the original main mount without changing live policy or data.


## 7. Native confirmation layout correction

- [x] 7.1 Reproduce strict-CSP native panel shrinkage, add CSS-only responsive wrapper sizing, verify real confirmation at 1704px/390px and independent shell regression, deploy main UI and commit only the coherent layout correction as 42ca3b4; record archive dependency assessment without closing unfinished passkeys.
