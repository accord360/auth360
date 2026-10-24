## 1. Baseline and shared foundation

- [x] 1.1 Investigate the recorded administrator invitation PostgreSQL failure and resolve its cause; verify the focused regression and complete customer PostgreSQL suite, recording current results.
- [x] 1.2 Map the existing administration operation inventory to explicit new screens/actions; verify no supported operation is dropped and no unrelated child creation is assigned to a parent row.
- [x] 1.3 Create `identity-console-ui` and `customer-identity-console` workspace packages with narrow presentation contracts; verify installation, typecheck and import-boundary tests prohibit app/server/session dependencies.
- [x] 1.4 Implement shared shell, navigation, Field controls, table, badges and accessible dialogs; verify SSR rendering, keyboard focus containment/restoration and alternate-host composition without API credentials.

## 2. Directory vertical slice

- [x] 2.1 Implement responsive sidebar/header, account/appearance controls and permission-filtered directory switching; verify desktop/mobile navigation, existing deep links and cross-directory state removal.
- [x] 2.2 Implement directory table, scoped search, pagination, create flow and empty/error/no-match states; verify real-API creation, forbidden access and accurate bounded-search labels.
- [x] 2.3 Implement directory overview with policy, authorized setup/readiness guidance, recent audit and Open customer login; verify real data, per-panel failures, no invented readiness and independent customer authentication.
- [x] 2.4 Implement directory settings/lifecycle and secondary technical metadata; verify labeled validation, stale revisions, explicit destructive confirmation and permission changes.
- [x] 2.5 Inspect production-built screenshots of the complete directory slice at desktop and mobile sizes in light/dark themes; fix hierarchy, overflow, contrast and focus issues before expanding the pattern.

## 3. Administrator workflows

- [x] 3.1 Migrate customers, invitations, identifiers, credentials and sessions into list/detail workflows; verify positive/denied actions and unchanged native credential isolation.
- [x] 3.2 Migrate organizations, members, invitations, ownership and lifecycle; verify role boundaries, confirmation targets and protected owner transitions.
- [x] 3.3 Build guided application registration/configuration, access assignments and integration metadata; verify supported flow/redirect validation, authority previews and one-time native secret issuance.
- [x] 3.4 Migrate providers and authentication policy screens; verify eligible configuration and write-only native secret replacement without hydration exposure.
- [x] 3.5 Migrate groups, roles, resources/scopes, resource sets, mappings and assignments; verify every inventory operation has a reachable named workflow and API denials remain authoritative.
- [x] 3.6 Migrate signing-key/readiness and audit screens; verify bounded audit navigation, unavailable states and unsafe key retirement rejection.
- [x] 3.7 Migrate administrator account, sessions, invitations and grants; verify last-owner safeguards, scoped delegates and absence of customer/platform session reuse.

## 4. Delivery and acceptance

- [x] 4.1 Fix CSS asset versioning/cache policy across SSR and client builds; verify a warm-cache container upgrade receives compatible current assets without manual cache clearing.
- [x] 4.2 Update browser journeys for the redesigned workflows and run the production-built real-API suite; verify security/context/native regressions and complete operation coverage.
- [x] 4.3 Verify all eight theme combinations, keyboard-only workflows, narrow/desktop layouts and visual states; record screenshots and observed results instead of relying solely on functional tests.
- [x] 4.4 Run frontend check/typecheck/unit tests/build, contract drift checks and applicable focused Rust checks after any prerequisite fix; record exact commands and unresolved limitations.
- [x] 4.5 Update package/app READMEs, documentation indexes and deployment guide with navigation, customer-login access, reuse boundaries and managed-platform non-goals; verify all referenced commands and paths.
- [x] 4.6 Build and deploy the updated non-root UI image with existing persistent configuration; verify health, API-only compatibility, login and upgrade behavior without changing database or issuer.
- [x] 4.7 Reconcile original task 8.5 using executed evidence, validate both OpenSpec changes strictly and report completion accurately; do not archive or implement platform provisioning as part of this change.

## 5. Complete observability

- [x] 5.1 Add optional Compose overlay and pinned Collector, Prometheus, Loki and Grafana configurations with bounded queues, persistent logs/metrics and loopback exposure.
- [x] 5.2 Route API/UI traces and structured logs plus native API and span-derived UI metrics; provision Grafana data sources, correlation links and overview.
- [x] 5.3 Verify real request correlation and query all backends, Grafana provisioning, telemetry secret exclusion and collector-outage behavior.
- [x] 5.4 Document startup, credentials, retention, limitations and reproducible verification; validate Compose and OpenSpec and deploy the stack.

## 6. Form control corrections

- [x] 6.1 Audit request fields, publish missing closed-choice schema metadata, and regenerate contracts/catalog; use validated dropdowns for scalar choices and multi-selects for closed lists.
- [x] 6.2 Correct contextual labels, descriptions and save-button copy; verify directory settings and other choice-bearing forms with regression tests.
- [x] 6.3 Run production browser verification, rebuild and deploy the UI while preserving the observability overlay and persistent configuration.

## 7. Product polish

- [x] 7.1 Refine navigation scope, page titles, policy labels, contextual empty states and search/save feedback.
- [x] 7.2 Verify presentation regressions and production browser journeys, including narrow/light/dark views.
- [x] 7.3 Build and deploy the UI with the existing observability stack; record checks and limitations.
- [x] 7.4 Add and verify policy-aware customer/organization authentication testing guidance with permitted links and explicit expected outcomes.

## 8. Guided provider setup

- [x] 8.1 Add provider-specific prerequisites, creation-to-detail navigation, callback and secret status, enable/test guidance.
- [x] 8.2 Improve native client-secret labels and return to provider setup; verify no hydration, secret echo or unauthorized actions.
- [x] 8.3 Run focused and real-API browser checks, update documentation, rebuild and deploy UI.
- [x] 8.4 Add favicon, contextual titles, polished directory selector and light/dark toggle with accent selection; verify persistence and safe return navigation.
- [x] 8.5 Extract reusable setup, workspace, appearance and secret-input components; implement accessible hidden-by-default eye toggles without credential hydration.
- [x] 8.6 Verify disabled providers are absent and configured enabled providers appear in customer login and complete the external sign-in flow.

## 9. External callback recovery

- [x] 9.1 Diagnose the reported Google callback and implement safe visible failure/retry guidance without weakening authentication checks.
- [x] 9.2 Verify closed-policy denial, open-policy fresh login, cancellation and callback security regressions; document setup guidance.
- [x] 9.3 Enable Finsnap signup as requested, rebuild and deploy, and record verification and remaining real-provider limitations.

## 10. Customer self-service polish

- [x] 10.1 Implement reusable customer shell, profile, navigation and appearance with explicit customer workflow/action ownership.
- [x] 10.2 Polish organizations, members/invitations, linked identities and security/session screens; preserve permission checks and native sensitive operations.
- [x] 10.3 Verify customer mutations, permission boundaries, desktop/mobile light/dark rendering and production journeys; update documentation.
- [x] 10.4 Build and deploy the UI with existing configuration and observability, check readiness and reconcile OpenSpec evidence.
- [x] 10.5 Diagnose the reported invitation failure and show actionable safe configuration feedback; verify without sending live email.

- [x] 10.6 Add official Google sign-in buttons with safe provider-kind metadata, validate contracts and native login behavior, and deploy both services.

- [x] 10.7 Polish hosted signup copy and share eligible provider buttons on login/signup; verify policy boundaries and native enrollment, rebuild and restart containers.

- [x] 10.8 Hide customer organization creation when policy is disabled; show invitation guidance, verify both policy states and API enforcement, rebuild and restart API/UI.

- [x] 10.9 Polish admin/customer list filter spacing and wording, hide empty-list filters, and verify filtering and empty states.

- [x] 10.10 Keep Scope catalog navigation visible after clicking and reloading; verify permission-filtered navigation and restart the deployed containers.

- [x] 10.11 Add accurate admin key/application readiness reasons and permitted setup links, test missing/registered/unknown states, rebuild and restart containers.
