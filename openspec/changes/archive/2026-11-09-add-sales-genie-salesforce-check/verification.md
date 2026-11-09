# Verification — basic Salesforce check

## Delivered behavior

- Optional Salesforce connector and trusted HTTPS My Domain settings; either both must be configured or neither. Duplicate Google connector IDs and untrusted origins fail validation.
- Identity-only `salesforce_connection_check` with no caller-controlled URL or arguments. Every request obtains a fresh Auth360 broker decision, calls only configured Salesforce UserInfo without redirects, validates bounded identity/organization fields, and excludes additional response fields.
- Connect Salesforce carries the same frozen customer/conversation/task context through current consent and returns automatically to the original answer. The developer allowance is exactly `id openid refresh_token` with a 600-second approval. CRM API permission was not granted.
- The result is rendered from validated facts without a model call. Salesforce profile history is withheld from later model turns, including after graph reset/recovery. The basic check works without Gemini configuration; ordinary model tasks still report missing model setup honestly.
- Unsupported Salesforce CRM requests report the limitation; no SOQL, record reads or writes were added. Provider failures do not claim success or leave a failed graph as pending approval.

## Automated evidence (2026-11-09)

- Final complete Sales Genie suite: **136 passed**, including existing native Chromium browser journeys, in 7.24 seconds. Twenty-four focused Salesforce cases cover optional/invalid config, exact-scope consent and callback, denial, replay, wrong customer, missing scope, revoked/expired authority, expired callback, safe provider failures, no redirects, bounded projection, profile isolation after recovery, and native original-query return with and without a model.
- Ruff lint/format, ty, and `git diff --check` passed. Dependency deprecation warnings from LangSmith remain; no test failures or ignored Salesforce checks.
- Initial full-suite attempt in restricted networking could not bind the three local browser fixtures; the authorized local-network rerun passed. Those initial failures are not counted as successful browser checks.
- No Rust/API contract/schema change was needed for this slice. The previous Salesforce scope-spelling reconnect correction is separately committed and verified in the archived Provider Connection Journey.

## Live acceptance

- Used the already signed-in authorized administrator UI to update the existing Salesforce catalog to canonical identity scope spelling, preserving stored client secret and callbacks. Added the existing Sales Genie Agent's Salesforce binding through the revision-checked management form, for 600 seconds. Private example settings point at that existing connector and the same My Domain. No secrets were copied into the plan, docs or tool inputs.
- Restarted the Python example to load the tested code. From Sales Genie, submitted “Check my Salesforce connection.” It offered **Connect Salesforce**, disclosed the identity-only check, and showed the exact Salesforce account separately from the approving Customer Identity account.
- Hosted consent displayed **Allow for 10 minutes**. Accepting returned directly to the unchanged original Sales Genie query and displayed **Salesforce connection verified** with account/name/organization metadata from the real provider. No user retyping or CRM operation was needed.
- Repeated the check: it answered directly under the current approval without another Connect or provider sign-in. Read-only protocol audit confirmed one consent and two successful credential deliveries for the initial acceptance. A request for Salesforce contacts reported the unsupported capability, leaving the composer available.
- Repeated the original-query consent/answer and current-approval reuse on the final deployed code after the profile-recovery refinement. The recent-authentication deadline was crossed during the verification pause: the hosted flow correctly required fresh customer sign-in, preserved the original query, then completed the answer after fresh approval. No stale bound session was silently substituted.
- These are real Salesforce identity endpoint results through Auth360 brokerage, not a mocked model success. The provider's existing saved connection was reused; this acceptance did not require a new upstream login/consent ceremony. Fresh upstream Salesforce reconnect was already verified separately in the completed Provider Connection Journey.

## Limits

This is an account/organization connectivity check only. It does not demonstrate Salesforce record access or mutation permission. Customer Identity retains provider refresh custody. Local example sessions remain single-process and are lost on restart as documented. No email was sent, no CRM data was queried, and no Salesforce record was changed.
