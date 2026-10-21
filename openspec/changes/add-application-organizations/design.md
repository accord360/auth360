## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [expand-authentication-with-oidc](../expand-authentication-with-oidc/proposal.md), [redesign-console-resource-experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- [Realm Role resolution](../../../apps/auth360-api/src/realm_roles.rs), [Client access](../../../apps/auth360-api/src/client_access.rs) and [scope authority](../../../apps/auth360-api/src/scope_authority.rs) are implemented. Organization membership/Client assignment adds a context restriction; it does not replace Client access, User scope entitlements, Client scope grants or consent. Use Resource Server-qualified scopes and retain `authz_model: "resource_scopes_v1"`, without Role/permissions claims or a new Application Permissions catalog.
- Existing management Tenant membership is not an application Organization. Add new Realm-owned records with composite context foreign keys; do not repurpose `tenant_user_mappings` or treat an Organization owner as a management User.
- Current [OAuth](../../../apps/auth360-api/src/oauth.rs) interactions, codes and refresh families bind Realm/User/Client/session, but have no Organization context. Carry an optional validated Organization context through all these stages and online introspection/UserInfo, not just the final JWT.
- Extend [lifecycle](../../../docs/runbooks/identity-lifecycle.md) for context-specific membership/Client-assignment revocation. Revoke only affected Organization authorization, preserving unrelated memberships and Realm-only flows; offline JWT acceptance remains bounded by expiry, not immediate revocation.

## Goals / Non-Goals

**Goals:** Realm-local application Organizations and memberships, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Renaming management Tenants to Organizations, sharing identities across Realms, automatic domain-based membership, enterprise federation/provisioning, and implicit management access for Organization owners.

## Decisions

1. Keep Organizations one level below Realm; management Tenant ownership stays unchanged. Use the same Realm User across Organizations, and enforce membership/context by (realm_id,organization_id,user_id). Use separate Realm or Tenant when identity or management isolation is required.

2. Define owner/member membership and explicit Client assignment. Organization-local actions require the current membership and current Resource Server scope entitlements and Client access; ownership alone cannot edit Realm configuration or grant Realm-wide roles. Protect the last active Organization owner.

3. Resolve active Organization from a server-validated selection in the authorization transaction, not a client-supplied trusted header. Optional organization_id in tokens means a context actually checked during issuance. Omit Organization context for existing Clients and reject selection from another Realm.

4. Invite via expiring single-use verification; acceptance proves the intended address and existing identity rather than merging by email. A future verified domain can route SSO but does not grant membership on its own.

5. Management admin pages use the shared resource experience; application members receive only their own Organization projections. Context changes cancel old caches, and membership revocation invalidates relevant grants/sessions according to the documented token policy.

### Interfaces and persistence

Add Organization directory/detail/create/update/lifecycle and invitation/membership operations under both Realm administration prefixes. Add application membership/context endpoints and bind optional organization context into authorization requests/tokens only for Clients configured to use it.

Add organizations, organization_user_mappings, organization_invitations and organization_client_mappings with realm_id composite FKs and optimistic revisions. Organization membership roles start as owner/member; they do not become management ConsolePermissions.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Organization roles can accidentally widen Realm authority; keep permission vocabularies and resolvers explicit.
- Existing Clients may assume Realm-only tokens; Organization claims are opt-in and contract tests cover old flows.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- SQLx/HTTP tests prove Realm isolation, uniqueness and last-owner protection.
- Fixtures prove single-use acceptance and unauthorized Organization selection fails.
- OAuth journeys prove old Clients remain compatible and revoked membership blocks new issuance.
- Browser journeys cover multi-Organization users, read-only access and stale-context clearing.
