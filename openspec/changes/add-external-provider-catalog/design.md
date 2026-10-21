## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md), [redesign-console-resource-experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- [Production custody](../../../docs/production-custody.md) is delivered through `SecretStore`, `encrypted_secret_records` and `encrypted_secret_versions`, including composite ownership constraints in migration `20261021000008`. Reuse `provider_client_secret` and existing static credential purposes instead of adding another vault or assuming an `oauth_access_token` purpose exists.
- The current [custody HTTP surface](../../../apps/auth360-api/src/secret_custody.rs) is Realm-scoped and guarded by `keys:rotate`. A raw secret record is not a provider configuration, managed registration or grant. Add provider-specific authorization and composite ownership bindings; never accept an arbitrary secret ID as sufficient permission to use it.
- Management-context envelopes exist at the storage/cryptography boundary, but deployment-owned registration configuration and explicit allowed-Realm bindings are new work. Realm permission must not expose a global registration or its secret.
- The delivered [dashboard components](../../../apps/auth360-web/src/features/realm) and [native custody forms](../../../apps/auth360-web/src/server/custody.server.tsx) are reusable. Vendor capability fixtures, bounded discovery/HTTP, SSRF validation and configuration testing still need implementation.
- This change can precede OIDC login; shared protocol helpers may be extracted when needed, but neither plan may depend on an unimplemented helper from the other or conflate login trust with API access.

## Goals / Non-Goals

**Goals:** External authentication provider catalog and app registrations, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Replicating Workato's action/trigger library, claiming every vendor supports every grant, arbitrary executable connector plugins, and automatic approval of third-party marketplace registrations.

## Decisions

1. Separate provider template, configured registration, external account connection and runtime access grant. Catalog entries describe auth capabilities rather than business actions. Reuse transport and standards mechanics with sign-in providers while keeping their trust, purposes and records separate.

2. Initial templates cover Salesforce authorization-code/refresh, Google OIDC/API OAuth, Microsoft OIDC/delegated and supported application credentials, plus generic OAuth2, API-key header, bearer and Basic auth. Only advertise capabilities implemented and tested for a template version; OAuth1 and password grant are excluded.

3. Managed registrations are operator-owned and configured explicitly per provider; customer registrations are Realm-owned. A provider is unavailable in managed mode until its operator registration and vendor verification requirements are satisfied. Customer-owned mode remains usable independently. Never infer tenant ownership from a client ID.

4. Validate configured HTTPS endpoints, issuer/discovery relationships and allowed redirects; enforce SSRF/DNS/IP protections, bounded HTTP response sizes, timeouts and credential-safe redirects. Support explicitly configured Salesforce org/environment endpoints without trusting arbitrary runtime URLs.

5. Credential placement is declarative and typed, with approved header names and forbidden transport/control headers. Do not put credentials in URLs by default. Static-auth templates cannot advertise OAuth consent or refresh. Client secret/configuration changes are revisioned, audited and can mark affected connections as requiring reconnection.

### Interfaces and persistence

Add provider catalog read operations and Realm-scoped configuration list/detail/create/update/test/disable operations under both prefixes. Expose managed registration availability and public metadata; customer client-secret inputs are write-only vault references after storage.

Add versioned provider templates, Realm configuration bindings, registration ownership mode, credential references, allowed scopes/origins/endpoints and typed authentication schemas. Platform-managed registrations have explicit Realm authorization bindings and never expose global credentials.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Provider behavior changes; version adapters and pin conformance fixtures with published capability documentation.
- Managed registrations require external approval; report unavailable configuration and retain customer-owned registration support instead of claiming production readiness.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- Tests prove Realm binding, versioning and write-only secret handling.
- Standards/provider fixtures verify declared grants and refresh behavior.
- SSRF, redirect, response-bound and invalid client-secret tests pass without logging secrets.
- Browser tests cover managed/customer modes, unavailable providers and safe credential replacement.
