## 1. App foundation and first administrator slice

- [x] 1.1 Map every design inventory row to generated API operations, permissions and acceptance cases; verify the delivered coverage matrix has no unassigned row.
- [x] 1.2 Scaffold `apps/customer-identity-ui` with pinned workspace tooling, SSR and separate feature/server folders; verify installation, typecheck and production build with `vp`.
- [x] 1.3 Add server-only runtime configuration and generated-client transport with bounded requests and safe error mapping; verify invalid production settings fail and secrets/internal URLs are absent from browser assets.
- [x] 1.4 Add sealed administrator/customer cookie primitives, key rotation, context binding and CSRF/security headers; verify tampering, cross-plane/directory substitution, expiry and foreign-origin submissions fail.
- [x] 1.5 Add the API's own administrator rotation/authorization projection through focused application/adapters contracts; verify pre-rotation access remains restricted and stale grants cannot authorize mutations.
- [x] 1.6 Deliver native administrator login, forced rotation, logout and a protected landing page using regenerated contracts; verify the bootstrap-owner journey against the real API with JavaScript disabled.

## 2. Shared shell and administrator account

- [x] 2.1 Build shared shadcn Field/controls, semantic themes, navigation and empty/error states; verify initial SSR HTML, keyboard focus, narrow layouts and all supported themes.
- [x] 2.2 Isolate router/query state per request and plane/directory/actor, cancel stale work on context switches; verify concurrent SSR users and delayed old responses cannot leak data.
- [x] 2.3 Implement administrator profile/password/session list/revocation; verify current-session revocation clears cookies and another administrator's sessions remain inaccessible.
- [x] 2.4 Implement native administrator invitation and recovery entry/completion at exact emitted link paths; verify GET does not consume proofs and expired/replayed/wrong-purpose links fail safely.

## 3. Product administration

- [x] 3.1 Implement administrator lifecycle, invitations and grant screens; verify owner/delegate restrictions, invitation expiry and last-owner protection.
- [x] 3.2 Implement directory list/create/settings/lifecycle and context navigation; verify permission-filtered access, bounded collections and revision-conflict handling.
- [x] 3.3 Implement directory customer list/detail, invitations, identifiers, credential/session management and lifecycle; verify supported actions and foreign-directory denial.
- [x] 3.4 Implement administrator organization/member/invitation/ownership/lifecycle screens; verify owner/dependency protections and denied administration actions.
- [x] 3.5 Implement group and membership screens; verify add/remove workflows, bounded lists and unauthorized mutations.
- [x] 3.6 Implement resources/scopes and dependency-aware lifecycle screens; verify scope mutations and live-dependency denials.
- [x] 3.7 Implement roles/resource sets/mappings/assignments and effective-authority views; verify grant constraints and preview agreement with API resolution.
- [x] 3.8 Implement client configuration/access/lifecycle and native one-time secret issuance/rotation documents; verify permitted flows, invalid configuration, and no secret in hydration or subsequent GET/reload.
- [x] 3.9 Implement provider settings/lifecycle and native write-only secret replacement; verify stored secrets are never rendered and denied updates remain denied.
- [x] 3.10 Implement signing-key metadata/lifecycle and readiness presentation; verify allowed rotation and unsafe retirement denial without private-key disclosure.
- [x] 3.11 Implement directory audit browsing; verify bounded pagination, safe event rendering and cross-directory permission denial.

## 4. Customer onboarding and account security

- [x] 4.1 Add public eligible authentication options and own-customer security projections to the API; regenerate contracts and verify no secrets/account-existence disclosure or cross-directory access.
- [x] 4.2 Implement directory-native login/signup and policy-aware entry screens; verify open/restricted policy, non-disclosing responses and administrator/customer cookie separation.
- [x] 4.3 Implement activation, verification/resend, recovery and customer invitation native forms at exact emitted paths; verify clean redirects, GET non-consumption, CSRF and expired/replayed proofs with JavaScript disabled.
- [x] 4.4 Implement customer profile, first-password enrollment/change and required recent-authentication handling; verify external-only enrollment and old-session invalidation against the API.
- [x] 4.5 Implement own session list/revocation/logout and invalid-session cleanup; verify remote revocation and directory isolation, including concurrent directory sessions.

## 5. Customer organizations

- [x] 5.1 Implement customer organization list/create/detail and solo-account empty states; verify creation policy and account usability without organization membership.
- [x] 5.2 Implement member/invitation lists, invite/resend/remove/role changes; verify owner/admin/member action boundaries and forged requests.
- [x] 5.3 Implement native organization invitation acceptance with preserved proof across sign-in; verify verified-recipient enforcement and no membership on GET.
- [x] 5.4 Implement ownership transfer and supported lifecycle actions; verify committed role changes immediately update UI authority and protected transitions fail safely.

## 6. Hosted authorization and external identity

- [x] 6.1 Add safe organization context to interaction projections; verify it derives from the persisted interaction and reveals no unauthorized organization data.
- [x] 6.2 Implement exact `/authorize` entry, sealed interaction context and native login/approve/deny screens; verify API proof/Origin forwarding and a real RP PKCE flow including denied consent and organization mismatch.
- [x] 6.3 Add opt-in hosted callback mode to external login/link starts, persist exact trusted callback URI and preserve legacy transactions; verify default direct mode, arbitrary-URI rejection, code-exchange URI equality and configuration-drift denial.
- [x] 6.4 Add typed provider-denial completion with validated state/browser proof and transaction cancellation; verify forged errors do not cancel another browser's transaction and canceled transactions cannot authenticate.
- [x] 6.5 Implement native UI external start/callback handlers with strict cookie forwarding, sealed browser flow context and server-only bearer consumption; verify successful login, wrong browser, replay, provider denial and no bearer JSON exposure.
- [x] 6.6 Implement customer linked-identity list/link/unlink and recent-authentication prompts; verify initiating-session binding, identity-switch rejection, last-method protection and no implicit email merge.
- [x] 6.7 Verify hosted continuations across password/external login and organization-bound consent using production-built UI and RP/provider fixtures; confirm state/nonce/PKCE/registered redirects and no unintended organization switch.

## 7. Independent deployment and observability

- [x] 7.1 Add non-root UI Docker image and optional `customer-ui` profile to customer Compose; verify independent startup, existing API-only startup, configured ports and graceful shutdown.
- [x] 7.2 Add secret-free health/readiness and bounded dependency handling; verify API outage and recovery without false authentication success.
- [x] 7.3 Add OpenTelemetry propagation/export and safe structured diagnostics using the existing collector/Jaeger topology; verify correlated UI/API traces, bounded labels and collector-outage behavior without sensitive values.
- [x] 7.4 Add runtime example configuration and replica/keyring support; verify restart, cross-replica sessions, bounded key rotation and failure on missing production secrets.
- [x] 7.5 Update app/workspace READMEs, documentation index and customer deployment/design guides; verify commands, exact email/provider callback paths, API compatibility, rollout and rollback instructions match delivered behavior.

## 8. Release acceptance

- [x] 8.1 Add production-built browser coverage for every inventory row with allowed and denied/error evidence; verify two directories, multiple administrator permissions, solo customers and organization roles against the real API.
- [x] 8.2 Run native sensitive journeys without JavaScript and inspect rendered HTML, hydration, browser storage, assets, logs and traces; verify credentials/proofs are absent except intentional native one-time secret presentation.
- [x] 8.3 Run security/context regression journeys covering CSRF, return URLs, cross-plane/directory cookies, concurrent SSR, late responses, revoked sessions and ambiguous mutation failures; record executed results.
- [x] 8.4 Run frontend check/typecheck/tests/build, customer contract generation/drift checks, Rust formatting/clippy and focused affected API/core tests using repository validation guidance; record exact commands and resolve failures.
- [ ] 8.5 Run container and browser smoke tests, accessibility/keyboard/responsive/theme checks and strict OpenSpec validation; deliver final coverage evidence and explicitly record any external-provider verification limits.
