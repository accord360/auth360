## 1. Prerequisites and Invariants

- [x] 1.1 Confirm `establish-principal-identity` is complete, synchronized, validated, and exposes the expected User/identifier/password contracts before implementation begins.
- [x] 1.2 Reconcile current Operator Session and console-vault behavior and document the non-reuse boundary for application User Sessions.
- [x] 1.3 Finalize Session ID/handle prefixes, idle and absolute lifetime bounds, security revision inputs, and generic authentication error policy.
- [x] 1.4 Define narrow User Session read, exact-revoke, and all-revoke permissions plus explicit built-in-role mappings.

## 2. Database Foundation

- [x] 2.1 Add a forward-only migration for opaque single-use User authentication interactions with Realm, continuation, expiry, and verifier constraints.
- [x] 2.2 Add Realm-scoped User Session persistence with Principal binding, authentication context, idle/absolute expiry, lifecycle, revocation, and security revision constraints.
- [x] 2.3 Add truthful password credential last-use/rehash metadata without exposing or rewriting credential history unsafely.
- [x] 2.4 Add same-Realm composite foreign keys, immutable ownership constraints, bounded indexes, verifier uniqueness, and non-cascading audit-safe references.
- [x] 2.5 Seed permissions/role compositions and advance the authorization revision consistently.
- [x] 2.6 Add SQLx tests for interaction single use, Session fixation resistance, expiry, Realm isolation, Principal disablement, exact/all revocation, race behavior, and audit transactionality.

## 3. Shared Contracts and Configuration

- [x] 3.1 Add transport-safe authentication interaction, method, Session summary/detail, collection query, and revocation contracts to `auth360-shared`.
- [x] 3.2 Add granular User authentication/Session capabilities and management permissions with serialization and unknown-value fail-closed tests.
- [x] 3.3 Ensure secret-bearing password/interaction/Session-handle requests use redacting wrappers and prove `Debug`/serialization cannot leak secrets.
- [x] 3.4 Add disabled-by-default API/UI configuration for authentication readiness, trusted hosted-login base, separate Session verifier key, lifetimes, and abuse limits.
- [x] 3.5 Add configuration tests for missing/weak keys, unsafe origins, invalid lifetime relationships, production defaults, and partial-readiness failure.

## 4. API Authentication Domain

- [x] 4.1 Implement Realm-bound authentication interaction creation, safe presentation lookup, expiry, and atomic consumption.
- [x] 4.2 Implement established email normalization plus active Realm/identifier/Principal/credential resolution with non-disclosing outcomes.
- [x] 4.3 Implement password verification using the API-private Argon2id utility, User pepper, dummy unknown-user verification, and safe rehash-on-success behavior.
- [x] 4.4 Implement layered source/Realm/concurrency abuse controls without high-cardinality identity labels or persistent denial-of-service lockouts.
- [x] 4.5 Complete authentication and Session creation atomically with handle rotation and allowlisted audit evidence.
- [ ] 4.6 Add focused tests measuring equivalent unknown-user/wrong-password response contracts and proving secrets never reach logs, errors, metrics, or audit.

## 5. User Session Domain and Management API

- [x] 5.1 Implement Session-handle resolution with active Realm/Principal/Session, expiry, and security-revision revalidation.
- [x] 5.2 Implement throttled last-activity/idle-expiry maintenance without extending absolute expiry.
- [x] 5.3 Implement bounded deterministic User Session list/detail management queries with mandatory Realm predicates and safe metadata only.
- [x] 5.4 Implement exact Session revocation and all-Session revocation with transaction-time authorization and idempotent safe semantics.
- [x] 5.5 Add management/authentication routes, body limits, structured errors, request correlation, capability discovery, and audit event mappings.
- [ ] 5.6 Add API tests for every built-in role, foreign Realm, disabled Realm/User, expired/revoked Session, stale authorization, concurrent revoke/resolve, and unavailable capability.

## 6. Hosted Login and BFF

- [x] 6.1 Add typed hosted-login routes and API-backed interaction presentation without exposing arbitrary continuations or domain decisions to the UI server.
- [x] 6.2 Implement browser-ephemeral password form state, protected submission, terminal clearing, generic errors, restart states, and trusted Realm presentation.
- [x] 6.3 Preserve CSP, no-store, framing, referrer, request-limit, same-origin, and CSRF protections across hosted-login routes.
- [x] 6.4 Add typed Session management server functions with response Realm/User ownership checks and safe error preservation.
- [ ] 6.5 Add BFF tests proving passwords/handles are absent from SSR, hydration, responses, URLs, storage, logs, and raw inspectors.

## 7. Admin Console User Sessions

- [x] 7.1 Enable User Session navigation/sections only when Session-read capability and permission are both present.
- [x] 7.2 Implement bounded Session metadata table/detail states with stable IDs, authentication method, honest timestamps/status, and no token browser.
- [x] 7.3 Implement exact and all-Session destructive confirmations with current backend-supported consequences and non-optimistic refresh.
- [ ] 7.4 Add component tests for unavailable/forbidden/empty/error states, partial authorization, stable Realm ownership, and revocation controls.

## 8. End-to-End, Documentation, and Validation

- [ ] 8.1 Run browser E2E for successful password login, wrong/unknown generic failure, Session persistence, exact revoke, all revoke, Principal disablement, expiry, and cross-Realm denial.
- [ ] 8.2 Run security tests for fixation, handle theft/replay, CSRF, rate limits, timing contract, secret scanning, SSR/hydration/browser storage, and attributed audit.
- [ ] 8.3 Update architecture, security/threat model, API, admin-console route/readiness matrix, operator-vs-User boundaries, configuration, deployment, and incident-revocation documentation.
- [x] 8.4 Reconcile only the supported User Session gates in `add-auth360-admin-console`; leave OAuth/OIDC, roles/grants, Services, Workloads, Agents, and Delegations incomplete.
- [ ] 8.5 Run formatting, strict locked Clippy, shared/API/UI tests, PostgreSQL-backed tests, both Dioxus feature checks, wasm32 validation, Compose/container checks, and secret scans required by project guidance.
- [ ] 8.6 Run `openspec validate establish-user-authentication --strict` and record every skipped environment-dependent check honestly.
