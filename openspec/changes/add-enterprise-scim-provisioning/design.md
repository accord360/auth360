## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-enterprise-sso-and-domain-policy](../add-enterprise-sso-and-domain-policy/proposal.md), [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- Existing [Realm User](../../../apps/auth360-api/src/realm_identity.rs), [Group](../../../apps/auth360-api/src/realm_groups.rs), [Role](../../../apps/auth360-api/src/realm_roles.rs) and [Client access](../../../apps/auth360-api/src/client_access.rs) mutations are the authority owners. Provision scoped mappings through those invariants, using Resource Server-qualified Role scopes rather than the removed Application Permissions catalog.
- Current direct/Group membership and assignment mappings do not represent SCIM source provenance. Add source-owned claims/supporting records so a source cannot take ownership of an existing manual grant, and removing one source leaves independently supported access intact.
- [console_notification_outbox](../../../apps/auth360-api/migrations/20261021000004_add_console_operations.sql) is an audit-to-management-notice projection, not a leased outbound job queue. Implement provisioning jobs, operation keys, leases, retry/checkpoint state and worker configuration explicitly; commit desired state, audit and job enqueue together.
- Reuse [custody](../../../apps/auth360-api/src/secret_custody.rs) for outbound credentials with explicit target bindings and internal authorization. Inbound bearer credentials remain scoped one-way verifiers. Add notifications as safe projections for authorized management recipients, not as job completion evidence.
- Preserve [lifecycle](../../../docs/runbooks/identity-lifecycle.md) context revocation and offline JWT limits. Source removal must invalidate its Organization-bound authorization without globally disabling a Realm User who retains independent access.

## Goals / Non-Goals

**Goals:** Inbound and outbound enterprise SCIM lifecycle, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Provisioning global management identities through customer SCIM credentials, arbitrary vendor business-data synchronization, and taking ownership of manually created grants without explicit mapping.

## Decisions

1. Implement RFC 7643/7644 core Users and Groups profiles, JSON PATCH, supported filters, pagination, externalId and ETag concurrency; advertise exactly implemented capabilities. Authenticate inbound SCIM with independently revocable Organization-bound credentials, never a management cookie or broad administrator token.

2. Inbound create/update maps source-scoped externalId to one Realm User and Organization membership. Do not merge by email; conflicts return SCIM errors. Source deactivation removes its Organization/application assignments and ends context-bound authorization, but does not disable an identity that still has independent active memberships or grants.

3. Outbound target assignments are explicit User/Group-to-application relationships authorized by the Realm administrator. Reconcile desired assignments into SCIM operations using an outbox, stable operation keys and external-ID mappings. Credentials are vault references and status reads never reveal them.

4. External requests cannot be atomic with local SQL transactions. Commit desired state plus audit/outbox first, use leases and bounded retries, and report pending/failed/drifted states honestly. A timeout after a remote write triggers lookup/reconciliation before another create; do not claim provider idempotency it does not support.

5. Dry-run shows only authorized proposed changes; applying a reconciliation revalidates source/target revisions. Disable stops new work and revokes inbound credentials without deleting evidence. Worker settings bound rate, response size, timeouts and retry horizon. Use standards fixtures and an injectable mock SCIM server.

### Interfaces and persistence

Expose /scim/v2/realms/{realm_id}/organizations/{organization_id}/Users, Groups, ServiceProviderConfig, ResourceTypes and Schemas with SCIM error/list envelopes. Add target configuration, mapping, assignment, dry-run reconciliation and retry operations under Realm administration.

Add provisioning sources/targets, scoped credential verifiers or protected outbound credential references, external-ID mappings, source-owned memberships/assignments, durable outbox jobs, attempts, checkpoints and reconciliation evidence.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Shared users could be globally disabled by one Organization; track provenance and remove only source-owned authority.
- Remote timeouts can create duplicates; reconcile with external-ID mappings before retrying creation.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- Database tests prove Organization isolation and independent memberships survive deprovisioning.
- Protocol tests cover PATCH, supported filters, ETags, pagination and SCIM errors.
- Mock-target tests cover retries, duplicate responses, partial failures and deprovisioning.
- Browser tests demonstrate pending/failed states, safe retry and dry-run revision conflicts.
