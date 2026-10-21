## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-application-organizations](../add-application-organizations/proposal.md), [add-passkeys-and-mfa](../add-passkeys-and-mfa/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- Organization context and assurance evidence remain planned dependencies. Enforce federation policy using their current context/method evidence through refresh and online token checks, not only at the login screen; do not weaken delivered [lifecycle checks](../../../docs/runbooks/identity-lifecycle.md).
- Existing [signing](../../../apps/auth360-api/src/signing.rs) and [KMS](../../../apps/auth360-api/src/kms.rs) support ES256 Realm JWT signing. That is not a SAML XML-signing adapter or certificate-rotation implementation. Explicitly select the SAML verifier/signing support needed by the supported profile, without exporting existing KMS private keys or advertising unsupported algorithms.
- [Secret custody](../../../apps/auth360-api/src/secret_custody.rs) can protect recoverable provider secrets; public federation certificates/metadata require versioning, not secret retrieval. Add separate deployment-authorized management provider bindings and Realm/Organization provider bindings.
- Domain challenges and SAML replay records need their own bounded expiry/retention rules integrated with the existing cleanup approach. Current management notifications and audit do not authorize a Realm User to administer federation.

## Goals / Non-Goals

**Goals:** Organization-specific enterprise federation and domain policy, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Auth360 acting as a general-purpose SAML identity provider for arbitrary downstream SaaS products, domain ownership automatically granting membership, and replacing the OAuth issuer used by existing Clients.

## Decisions

1. Auth360 is an upstream OIDC relying party and SAML service provider; existing Clients continue using Auth360 OAuth/OIDC. This supports enterprise SaaS login and workforce login to Auth360-managed applications without silently expanding into downstream SAML IdP issuance.

2. Use DNS TXT verification with random expiring challenges, explicit verification timestamps and rechecks before reassignment. A domain identifies routing policy only; Organization membership remains a separately verified grant. Resolve ambiguous domains through explicit Organization selection.

3. Start with SP-initiated SAML Web Browser SSO using HTTP-Redirect requests and HTTP-POST signed responses/assertions. Validate configured issuer, Destination, Audience, Recipient, InResponseTo, time windows, assertion signature placement and single-use replay IDs. Reject unsolicited IdP-initiated responses initially. Use a maintained audited SAML/XML signature implementation with wrapping-attack regression fixtures rather than custom signature parsing.

4. Require current Organization membership or explicit eligible invitation/JIT policy before binding enterprise identity. Use stable provider-specific subject keys; changed email or matching domains never merge accounts. Enforced SSO applies to Client/context policies and cannot be bypassed by local-password setup or recovery.

5. Support certificate overlap and test configuration before enforcing it. Do not enable an enforcement policy that strands all management administrators; preserve a separately configured, audited emergency administrator path. Management policies are deployment-owned and never inherited from an Organization.

### Interfaces and persistence

Add Realm Organization federation/domain/policy administration plus public SAML metadata and bound authentication callback/ACS routes. Add separately authorized global-management federation configuration. OIDC uses the prior provider flow; SAML produces a local authenticated-session continuation, not application tokens directly.

Add Organization federation bindings, verified-domain challenges, SAML metadata/certificate versions and expiring request/replay records. Management provider configuration remains distinct. All Realm-owned bindings carry composite context keys and revisions.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Federation misconfiguration can lock out an enterprise; test-before-enforce and an audited recovery path precede activation.
- XML signature attacks are subtle; use a mature verifier and malicious-response fixtures, not custom canonicalization.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- Tests reject stale challenges, duplicate claims and domain-only membership escalation.
- Conformance fixtures cover wrapping, replay, wrong audience/recipient/request and certificate rollover.
- Journeys prove SSO-only enforcement, eligible provisioning and independent identity planes.
- Browser tests cover test-before-enforce, read-only administration and last-admin protection.
