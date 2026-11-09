## 1. Reconcile contracts and establish policy

- [x] 1.1 Reconcile the completed Sales Genie prerequisite with these deltas, replacing its unconditional reauthentication assertion while retaining scope/isolation/resume coverage; verify both changes with strict OpenSpec validation and record the final spec order.
- [x] 1.2 Add developer-owned provider-binding duration and authoritative agent/duration/custody view contracts, documenting default, absolute maximum, session cap and legacy field rejection; regenerate Customer API clients and verify contract drift/type checks.
- [x] 1.3 Add a forward duration migration with range constraint/default and snapshot compatibility; verify upgrade from the current schema preserves connections, credentials, generations and existing deadlines, and invalid duration SQL fails.

## 2. Enforce duration and authentication in the API

- [x] 2.1 Implement authorized revision-checked duration configuration including guided agent bindings and atomic configuration audit; verify foreign/unauthorized writes and zero/negative/fractional/overflow/over-maximum values fail without mutation.
- [x] 2.2 Freeze duration/revision in provider interactions, derive lifetime from that configuration and reject browser overrides; verify URL/form/callback/broker tampering, stale registration, session-cap refusal and code-exchange races cannot increase authority.
- [x] 2.3 Add API-owned nonbinding authentication eligibility and enforce freshness before binding and at effects; verify recent-session reuse, stale-session rejection, revocation races and non-disclosing missing/foreign interaction behavior.
- [x] 2.4 Preserve broker renewal and existing deadlines; verify saved refresh custody survives approval expiry, expired approvals cannot obtain credentials, current approvals can renew safely and uncertain refresh is never replayed.

## 3. Native consent and protected authentication continuation

- [x] 3.1 Handle typed login requirements before binding in native hosted flows without treating outages as login requests; verify sealed same-directory/browser return, explicit forced login, stale-after-binding termination and customer-switch rejection.
- [x] 3.2 Implement the responsive horizontal agent consent with trusted registration/account metadata, readable scopes and visible saved-custody/residual-access/model-sharing disclosures; verify ordinary login-only presentation remains distinct and unknown email/scope fallbacks are truthful.
- [x] 3.3 Remove the customer duration selector and render summary plus Allow button from the frozen duration; verify ten-minute/ten-hour/seconds labels, disabled/unsupported state and manipulated native POST rejection with JavaScript disabled.
- [x] 3.4 Preserve protected application-origin callback destinations and account-origin management destinations on success, denial and safe failures; verify managed base paths, standalone routes, cross-origin returns and replay resistance.

## 4. Sales Genie continuation

- [x] 4.1 Remove unconditional forced-login behavior after hosted eligibility support and implement at most one fresh authentication attempt within the original pending-task lifetime; verify same-customer continuation and fresh proofs without bound-session substitution.
- [x] 4.2 Resume the frozen original query once after provider and application approval, retaining request-bound sharing consent; verify Calendar never selects Gmail, existing grants avoid Connect and changed/expired/replayed callbacks perform no tool call.
- [x] 4.3 Preserve accurate failures and an available composer, mutation review and uncertain-write evidence; verify provider quota/configuration errors retain valid connections and neither failed consent nor restart retries a write.

## 5. Delegation audit and customer history

- [x] 5.1 Add missing attributable consent/configuration/denial/revocation/delivery metadata using correct-plane transactional events and fixed safe failure categories; verify atomic rollback, exact approved duration/deadline and secret/callback/mail-content exclusion.
- [x] 5.2 Expose bounded owner-scoped access history with server-side application/service/outcome filters and authorized directory audit visibility; verify pagination, foreign-customer/admin/platform rejection and honest expiry versus observation timestamps.
- [x] 5.3 Add the customer access-history view and links from consent/access controls; verify the customer can inspect who/what/when/permissions/duration/outcome without seeing raw credentials or implying Auth360 observes downstream tools.

## 6. Acceptance, documentation and rollout

- [x] 6.1 Run focused Rust/PostgreSQL, hosted UI and Sales Genie tests plus relevant formatting/lint/type/contract checks from the validation skill; record actual results and explicitly distinguish ignored and unrun checks.
- [ ] 6.2 Run built browser journeys for fresh/recent/stale sessions, provider allow/deny, same-task answer, revoked/expired authority, duration tampering and native consent across desktop/mobile, light/dark, keyboard and no-JavaScript; save reviewed screenshots and verify no hydration/storage/log secret exposure.
- [x] 6.3 Update affected application/setup/provider-authorization documentation with developer configuration, session-duration prerequisites, saved-custody limits, audit access, compatibility and paired data-preserving rollout/rollback; verify the documented setup and migration rehearsal without changing live credentials.
- [ ] 6.4 After implementation, separately rehearse authorized live Google/Calendar and shared Salesforce connection consent with real accounts, recording safe metadata and callback/history outcomes; do not report fixtures as live-provider evidence or send mail without explicit instruction.
- [x] 6.5 Strict-validate final OpenSpec artifacts and review the delivered behavior against every scenario before syncing/archiving; record implementation and validation evidence without marking unverified live behavior complete.

## 7. Follow-up display refinements

- [x] 7.1 Preserve the consent design while fitting normal desktop zoom; keep decision controls visible on small viewports and verify native forms, focus, disclosures and no clipping at desktop/mobile sizes.
- [x] 7.2 Project and display the verified last successful connection/reconnection time, with ownership checks, grouped account aggregation and unavailable-history fallback; verify refresh/delivery/email-label updates do not masquerade as reconnection.
- [x] 7.3 Add separately labeled recorded provider-token and access-delivery counters from scoped audit evidence; verify successful issuance versus repeat delivery, failure exclusion, account grouping and ownership isolation.
- [x] 7.4 Render customer and administrator Access history within the shared dashboard shell, retaining native GET filters, scoped pagination, theme and navigation; verify both mounts and mobile layout.
- [x] 7.5 Apply history filters on change with active controls/chips/count and reset, clearing stale pagination; retain a no-JavaScript fallback and server-side filtering.
- [x] 7.6 Correct native sign-in autocomplete for browser-managed email/password, disable identifier capitalization/spelling changes, and verify existing case-insensitive administrator/customer email matching without exposing credentials.

## 8. Combined account permission consent

- [x] 8.1 Resolve the combined-token delivery model and reconcile exact-scope client/broker contracts before implementation; never treat a broad token as narrow authority.
- [x] 8.2 Replace the hosted reconnect queue with one API-owned, bounded, frozen account reconnect transaction requesting the validated permission union and supported email claims once.
- [x] 8.3 Validate subject, actual scopes, registration, membership and generation races before atomic custody updates; preserve owner isolation, existing approvals and audit attribution.
- [x] 8.4 Update compatible agent requests/approval presentation for actual token permissions, preserving developer allowances, duration and explicit accept/deny; reject unsafe legacy queued continuations.
- [x] 8.5 Verify one provider start/code exchange, no email-only follow-up, allow/deny/partial permissions, wrong account, stale/foreign/replayed state and no partially committed updates with API and built browser tests.
- [x] 8.6 Regenerate affected contracts, update guides/evidence and deploy compatible API/UI/client artifacts without resetting saved provider credentials.


Administrator relationship and provider-first presentation work is tracked in `clarify-connected-app-configurations`.

## 9. Live-test follow-up

- [x] 9.1 Preserve provider-confirmed account emails when combined consent omits the email claim; recover legacy display labels only within the same directory, customer, configuration and provider subject, refusing ambiguous labels.
- [x] 9.2 Replace the bare automatic-navigation document with a compact accessible handoff card and native fallback link, preserving trusted destinations, automatic continuation and script-free CSP.
- [x] 9.3 Verify API and built-browser regressions, deploy with custody preservation, restart the local stack without clearing data, and verify live labels and service readiness.
