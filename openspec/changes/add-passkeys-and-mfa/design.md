## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [expand-authentication-with-oidc](../expand-authentication-with-oidc/proposal.md), [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- The [OIDC plan](../expand-authentication-with-oidc/design.md) must first generalize Realm session resolution and online token checks. Build on its method evidence and existing `authenticated_at`; do not infer assurance from the current password/bootstrap method strings.
- [Secret custody](../../../apps/auth360-api/src/secret_custody.rs) already accepts `mfa_seed` and separates management/application contexts. Add authenticator-to-secret ownership and authorized internal consumption for each plane. The existing Realm-admin `keys:rotate` custody surface is not authorization to enroll or read another User's factor.
- Recovery codes remain one-way verifiers; WebAuthn public credentials are not recoverable secrets. Preserve the existing session security revisions, same-transaction audit and [lifecycle cleanup](../../../apps/auth360-api/src/lifecycle.rs); add challenge retention/replay rules explicitly.
- Console notifications currently target management Users only. Reuse the OIDC change's separate Realm account-security/reminder boundary rather than sharing management recipients.

## Goals / Non-Goals

**Goals:** Passkeys, MFA, step-up and recovery in both planes, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** SMS/voice authentication, treating all upstream OIDC logins as MFA, homegrown WebAuthn cryptography, and recovery that bypasses enforced enterprise policy.

## Decisions

1. Use a maintained WebAuthn implementation with configured RP IDs/origins; credentials, challenge transactions and user handles are bound to their own plane/Realm. Verify challenge, origin, RP ID, user verification and signature; handle multi-device credential counters according to WebAuthn semantics rather than treating every zero counter as cloning.

2. Support TOTP as the initial additional factor and use protected recoverable seed storage. Enrollment is pending until a valid proof completes; rate-limit attempts and reject reuse of an accepted time step. Recovery codes are shown once, stored as verifiers and consumed atomically.

3. Separate primary authentication from assurance completion. Passwordless passkeys require user verification for strong-authentication policy; upstream OIDC assurance is accepted only through explicit issuer-specific policy mapping. Never infer MFA solely from an authentication-method name.

4. Require recent authentication/step-up for adding/removing factors or replacing recovery codes. Do not remove the last policy-compliant method; preserve last-administrator recovery through explicitly audited break-glass procedures rather than anonymous email-only bypass.

5. Keep password, TOTP and recovery input in native non-hydrated forms. WebAuthn requires a small dedicated browser ceremony that sends only public challenge/assertion data; no passwords or link tokens enter general application caches.

### Interfaces and persistence

Add own-account passkey/TOTP enrollment begin/complete, challenge begin/complete, recovery-code regenerate/use and authenticator metadata/revoke operations separately by plane. Sensitive operations can return authentication_required/step_up_required continuations without releasing credentials.

Add plane-specific authenticators with common lifecycle metadata and typed WebAuthn public credentials, encrypted TOTP seed references and hashed recovery codes; add single-use expiring challenge transactions and session assurance records.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Users can lock themselves out; enrollment confirms recovery and last-method guards are tested.
- RP origin changes invalidate passkeys; require explicit stable origin configuration and migration documentation.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- Fixtures prove no cross-Realm/plane reference and atomic single-use challenges.
- Virtual-authenticator browser tests cover origin/RP/UV failures and valid synced credentials.
- Clock-controlled tests cover enrollment, replay, throttling and one-time recovery.
- End-to-end tests prove sensitive actions remain blocked until required assurance and last-method guards preserve recovery.
