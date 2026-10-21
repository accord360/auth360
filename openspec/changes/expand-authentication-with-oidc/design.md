## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md), [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Goals / Non-Goals

**Goals:** Password-optional OIDC authentication in both identity planes, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Sharing identities across planes, automatically merging matching emails, implicitly granting API scopes after login, passkeys/MFA implementation, or password bypass of enforced enterprise SSO.

## Decisions

1. Share OIDC protocol mechanics and validation, not identity persistence or authority. Global login providers are deployment-admin configured; Realm providers are Realm-owned. A provider enabled in one plane is never implicitly trusted in the other.

2. Use Authorization Code with PKCE S256, server-held state, nonce, exact callbacks and issuer/audience/signature/time validation. Bound outbound discovery/JWKS calls and validate configured URLs against SSRF, redirect and issuer-confusion attacks. Choose maintained Rust OIDC/HTTP libraries after a focused compatibility test instead of writing token verification from scratch.

3. Key external links by configured issuer and subject. Linking requires recent authentication to the current account and proof of the new identity; do not merge by email. An unlinked matching-email login requests verified linking rather than creating duplicate identity or transferring ownership.

4. Permit external-only accounts and retain current native password/signup/bootstrap paths. Management federated signup follows verified-email onboarding/invitation rules and creates no unsolicited authority; Realm JIT provisioning is opt-in with closed signup default. An existing claim_required identity still needs approved activation/linking proof.

5. Replace active-password existence checks in require_live_session with current User/session security revision, enabled method/policy and lifecycle checks. Unlinking or disabling an authentication method invalidates affected sessions and cannot remove the last permitted recovery/authentication route without an approved recovery path.

6. Project password_setup_recommended from active-password absence plus effective local-password policy. Show a persistent banner and account notification until setup succeeds; management uses account security, Realm Users use a hosted account-security page and safe application API. Do not place Realm-user account controls in the management console. Establishing a password requires recent verified authentication and never converts SSO-only policy into password login.

### Interfaces and persistence

Add plane-scoped login-provider metadata/configuration, authentication start/callback, linked-identity list/link/unlink, own account authentication-method summaries and native password-enrollment operations. Authentication transactions return a bounded continuation rather than exposing upstream tokens. Existing password endpoints remain compatible.

Add separate management and Realm external-identity links unique by provider configuration/issuer/subject; separate plane-bound authentication transactions and method evidence. Extend session authentication_method constraints and record amr, authenticated_at and assurance evidence without copying external tokens into sessions.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Email matching can enable takeover; require explicit verified linking and bound callbacks.
- Optional passwords can break existing lifecycle checks; prove external-only login through consent, issuance, refresh and logout.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- SQLx tests prove issuer/subject uniqueness, replay rejection and plane isolation.
- Provider fixtures cover Google/Microsoft/custom discovery, nonce/state/issuer/audience failures and disabled providers.
- HTTP journeys cover external-only accounts, signup/invitations, claim_required identities, refresh and logout.
- Browser tests prove persistent reminders, successful dismissal after setup and suppression under SSO-only policy.
