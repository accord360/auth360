## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-production-key-and-secret-custody](../2026-10-21-add-production-key-and-secret-custody/proposal.md), [add-console-operations-and-notifications](../2026-10-21-add-console-operations-and-notifications/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- [Realm authentication](../../../../apps/auth360-api/src/realm_authentication.rs) still creates password sessions and `resolve_session` requires a live password credential. In [OAuth](../../../../apps/auth360-api/src/oauth.rs), both `require_live_session` and `access_token_is_live` repeat that requirement; the latter protects introspection and UserInfo. Generalize all three paths, preserving active User/Realm/Client checks, session expiry/revocation, security revisions and refresh-family lineage. Keep password verification on password-specific login paths.
- Both session tables already have `authenticated_at`; extend their constrained `authentication_method` values and add method/provider/assurance evidence rather than recreating timestamps. Management bootstrap restrictions and verified signup remain intact. Existing downstream OIDC issuance is not upstream OIDC login.
- [Custody](../../../../apps/auth360-api/src/secret_custody.rs) already provides `SecretStore` and `provider_client_secret` envelopes with immutable plane/Realm/purpose/version context. Provider-to-secret bindings and authorized internal consumption are new work; the current administrative custody routes are Realm-scoped, not global management-provider configuration.
- [Console notifications](../../../../apps/auth360-api/src/console_operations.rs) currently reference management `users` and reconcile Realm protocol-setup conditions. Add a distinct password-setup condition without letting that reconciliation resolve unrelated notices. Realm-user reminders need separate plane-bound persistence/projections; never insert Realm identities into management recipients.
- Preserve the delivered [identity lifecycle](../../../../docs/runbooks/identity-lifecycle.md) lock order and revocation triggers. Add bounded retention for new authentication transactions without removing replay or audit evidence.

## Goals / Non-Goals

**Goals:** Password-optional OIDC authentication in both identity planes, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Sharing identities across planes, automatically merging matching emails, implicitly granting API scopes after login, passkeys/MFA implementation, or password bypass of enforced enterprise SSO.

## Decisions

1. Share OIDC protocol mechanics and validation, not identity persistence or authority. Global login providers are deployment-admin configured; Realm providers are Realm-owned. A provider enabled in one plane is never implicitly trusted in the other.

2. Use Authorization Code with PKCE S256, server-held state, nonce, exact callbacks and issuer/audience/signature/time validation. Bound outbound discovery/JWKS calls and validate configured URLs against SSRF, redirect and issuer-confusion attacks. Choose maintained Rust OIDC/HTTP libraries after a focused compatibility test instead of writing token verification from scratch.

3. Key external links by configured issuer and subject. Linking requires recent authentication to the current account and proof of the new identity; do not merge by email. An unlinked matching-email login requests verified linking rather than creating duplicate identity or transferring ownership.

4. Permit external-only accounts and retain current native password/signup/bootstrap paths. Management federated signup follows verified-email onboarding/invitation rules and creates no unsolicited authority; Realm JIT provisioning is opt-in with closed signup default. An existing claim_required identity still needs approved activation/linking proof.

5. Replace active-password existence checks in Realm resolve_session and OAuth require_live_session/access_token_is_live with current User/session security revision, enabled method/policy and lifecycle checks. Unlinking or disabling an authentication method invalidates affected sessions and cannot remove the last permitted recovery/authentication route without an approved recovery path.

6. Project password_setup_recommended from active-password absence plus effective local-password policy. Show a persistent banner and account notification until setup succeeds; management uses account security, Realm Users use a hosted account-security page and safe application API. Do not place Realm-user account controls in the management console. Establishing a password requires recent verified authentication and never converts SSO-only policy into password login.

### Interfaces and persistence

Add plane-scoped login-provider metadata/configuration, authentication start/callback, linked-identity list/link/unlink, own account authentication-method summaries and native password-enrollment operations. Authentication transactions return a bounded continuation rather than exposing upstream tokens. Existing password endpoints remain compatible.

Add separate management and Realm external-identity links unique by provider configuration/issuer/subject; separate plane-bound authentication transactions and method evidence. Extend session authentication_method constraints and add amr and assurance evidence alongside existing authenticated_at without copying external tokens into sessions.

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

## Delivered design refinements — 2026-10-22

Discovery readiness and the console onboarding projection also contained
password-presence gates; both now recognize permitted external links. Provider
client authentication follows discovery (`client_secret_basic` or
`client_secret_post`), with S256 PKCE in all cases. Provider administration uses
native authorized collection/new/edit forms to keep client secrets out of
hydration. Local-password policy is stored on Users and Realms; an enterprise
policy-management UI/API remains outside this authentication change.

See [conformance.md](conformance.md) for the delivered boundaries and evidence.

### Local provider save repair (2026-10-24)

Local development must support the same provider configuration flow. Initialize
the envelope store for the existing local-only `local_dev` configuration, using
the configured development encryption key and a domain-separated authenticated
wrapping context. Persist wrapped data keys and ciphertext through the existing
schema; retain plane/Realm/purpose/record/version binding. Never fall back from
configured KMS to local wrapping, or enable local wrapping outside local mode.
Changing the development key invalidates existing local envelopes. Migration to
KMS requires replacement credentials rather than silently interpreting local
ciphertext as KMS ciphertext.
