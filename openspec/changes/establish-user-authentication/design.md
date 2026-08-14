## Context

See `proposal.md` for motivation. This change begins only after `establish-principal-identity` is complete and synchronized. At that point Auth360 has Realm-scoped Users, lifecycle-managed email identifiers, API-private Argon2id password credentials, operator authorization, audit, capability discovery, and the Dioxus admin-console BFF. It does not have application User Sessions or a general-user protocol.

Control-plane Operator Sessions and console-vault records are security-boundary references, not persistence models to reuse. The API remains the authority for password verification, Session lifecycle, Realm isolation, and audit. The Dioxus server renders hosted login and forwards protected inputs without owning authentication rules.

## Goals / Non-Goals

**Goals:**

- Create one protocol-neutral User authentication result and revocable Session model that later OAuth/OIDC and federation can consume.
- Make Principal status, credential status, Session status, expiry, and security revisions explicit runtime authorization inputs.
- Reuse proven cryptographic utilities while preserving separate Operator and User records, peppers, Sessions, permissions, and audit events.
- Give administrators safe Session visibility and revocation without exposing handles or inventing token state.

**Non-Goals:**

- Issuing authorization codes, OAuth access/refresh tokens, ID Tokens, or application claims.
- Adding external providers, recovery, verification delivery, MFA, passkeys, consent, or account linking.
- Turning the admin-console cookie vault into an application Session system.
- Allowing a User Session to authorize management-plane operations.

## Decisions

### 1. Model application User Sessions independently

Add normalized `user_authentication_interactions` and `user_sessions` tables. Session IDs use the existing opaque prefixed UUIDv7 convention. Any browser-facing handle is random, stored only as a keyed verifier, rotated at authentication completion, and separate from the stable Session ID.

Session rows carry `realm_id`, `principal_id`, status, authentication method, authentication time, last activity, idle expiry, absolute expiry, revocation timestamps/reason, and a security revision snapshot. Composite same-Realm foreign keys prevent cross-tenant binding. No access or refresh token is stored because those do not exist in this change.

Alternative: reuse `operator_sessions` or `console_sessions`. Rejected because they authorize the control plane, have different clients/actors, and would couple Realm deletion and application authentication to global operators.

### 2. Keep authentication interactions opaque and single-use

The API creates a short-lived interaction with Realm, enabled authentication methods, and an allowlisted continuation type. It returns an opaque handle; only a keyed verifier is persisted. Completion locks and consumes the interaction, verifies current User state, creates the Session, rotates to a new Session handle, and appends audit in one transaction.

Interactions do not initially accept arbitrary URLs. The continuation is an internal enum/reference so the later OAuth change can bind an authorization request without weakening redirect validation.

Alternative: post credentials directly to a final Session endpoint. Rejected because it has no safe continuation primitive for OAuth/federation and makes replay and state binding harder.

### 3. Resolve identifier and password inside one Realm

Authentication normalizes the submitted email with the established policy, looks up only an active identifier in the requested Realm, then loads the active User Principal and active password credential. Unknown-user paths perform a bounded dummy Argon2id verification so response behavior does not trivially reveal existence. External errors are generic; internal audit/trace outcomes are allowlisted.

Password verification uses the API-private utility and the User-specific pepper. Successful verification may replace an outdated hash using the existing credential history rules and records truthful `last_used_at` metadata added by a forward migration.

Alternative: share Operator credential queries. Rejected; only the Argon2 utility and parameter policy are shared.

### 4. Use layered abuse controls

Apply bounded request bodies, per-source and per-Realm rate buckets, global concurrency limits for expensive Argon2 work, and jittered generic failures. Raw emails are never metric labels. Persistent account lockout is not introduced because it enables denial of service against known identifiers; future risk policy can add step-up or adaptive controls.

### 5. Revalidate live state on every Session resolution

Session resolution requires active Realm, Principal, and Session plus current security revision. Principal disablement and all-Session revocation therefore take effect without waiting for absolute expiry. Idle activity updates are throttled to avoid a write on every request while preserving bounded idle semantics.

Later OAuth token issuance must reference the Session ID and authentication time. This change exposes a private API-domain authentication context, not a shared transport authority object.

### 6. Separate management permissions and audit events

Add narrow `user_session_read`, `user_session_revoke`, and `user_session_revoke_all` permissions, following established built-in-role philosophy. Authentication itself is a public Realm operation and never uses management permissions. Management reads/mutations repeat authorization within transactions and enforce route Realm predicates.

Audit events include `user.authentication.succeeded`, bounded failure classes, `user.session.created`, `user.session.revoked`, `user.sessions.revoked`, and expiry/administrative events where actionable. Passwords, handles, network addresses, and raw user agents are excluded; safe derived network/device summaries are optional and bounded.

### 7. Host login in Dioxus without moving authority into the UI

Add a Realm-aware hosted-login route to `auth360-ui`. The server obtains interaction presentation data from the API and submits credentials through an API call. Password signals exist only after hydration and are cleared after any response. SSR renders no password value or secret-bearing interaction state beyond the opaque handle required in the protected flow.

The existing admin console consumes safe Session management server functions. Capability discovery differentiates authentication readiness, Session read, and Session revocation. The UI does not query PostgreSQL, verify passwords, resolve identifiers, or decide Session validity.

### 8. Roll out behind complete readiness

`AUTH360_USER_AUTHENTICATION_ENABLED` defaults false. Readiness requires migrated identity/session schema, valid User credential pepper, separate Session verifier key, bounded lifetimes, and trusted hosted-login base. Routes and capabilities remain absent until all prerequisites hold.

## Risks / Trade-offs

- **[Authentication timing can reveal identifiers]** → Use the same normalization path, dummy Argon2 work, generic errors, bounded jitter, and regression measurements.
- **[Session handles can be stolen]** → Store only keyed verifiers, rotate at login, use Secure/HttpOnly/SameSite cookies where a browser Session is materialized, enforce expiry, and support exact/all revocation.
- **[Session activity writes can overload PostgreSQL]** → Coalesce last-activity updates and index only bounded management/resolution paths.
- **[Principal disablement can race Session creation]** → Lock and revalidate Principal/credential state in the completion transaction; revalidate on resolution.
- **[Hosted login expands the UI threat surface]** → Strict CSP, no third-party scripts, no secret serialization, same-origin protections, and API-owned interaction validation.
- **[This capability is not useful to relying applications by itself]** → Accept the staged boundary; it provides a testable authentication substrate for the next OAuth/OIDC change without combining two high-risk migrations.

## Migration Plan

1. Complete, validate, sync, and archive `establish-principal-identity` and reconcile its User console gates.
2. Add forward-only interaction/Session schema, permission seeds, indexes, constraints, and SQLx tests while the feature is disabled.
3. Add safe contracts, API authentication/Session domain behavior, abuse controls, management routes, audit, and capabilities.
4. Configure separate Session verifier material and bounded lifetimes in a non-production environment; validate enumeration and revocation behavior.
5. Deploy hosted login and admin Session UI, then run server/WASM/browser tests with real role variants.
6. Enable capability only after API and UI readiness. Rollback disables capability and preserves Session/audit history; do not reverse the schema.
