## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-enterprise-scim-provisioning](../add-enterprise-scim-provisioning/proposal.md), [add-agent-credential-broker](../add-agent-credential-broker/proposal.md), [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- Use [Realm Role](../../../apps/auth360-api/src/realm_roles.rs) and [Client access](../../../apps/auth360-api/src/client_access.rs) resolution to explain current direct/Group-derived scopes and access. The Application Permissions catalog is retired; review actual scope/membership/assignment/grant paths, not legacy permission strings or token Role claims.
- Organization/source provenance and connection/workload grants remain planned dependencies. Snapshot their actual accepted IDs and revisions after delivery instead of treating current Realm mappings as already source-aware.
- [plane_audit](../../../apps/auth360-api/src/plane_audit.rs) provides transactional evidence; [console operations](../../../apps/auth360-api/src/console_operations.rs) provides management-recipient notices. Neither is a review campaign engine or enforcement job queue. Add review enforcement records and invoke the owning services; reuse SCIM jobs for downstream outcomes once implemented.
- Reviewers of the initial administrative campaign surface are authorized management Users scoped to Realm/Organization resources. Realm membership alone is not reviewer authority. Deadline conditions need deduplication and reconciliation that does not resolve unrelated setup/connection notices.
- Preserve [lifecycle](../../../docs/runbooks/identity-lifecycle.md) revocation and offline JWT limits. An applied local decision does not prove remote SCIM completion, removal of alternative access paths or recall of already-released provider credentials.

## Goals / Non-Goals

**Goals:** Enterprise access review campaigns and revocation evidence, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Certification claims, automatic policy decisions by an AI model, silently removing all inherited paths, and restoring access simply because a campaign is reopened.

## Decisions

1. Campaigns are Realm/Organization scoped initially; they review application memberships, assignments and broker grants. Management/global access certification is a separately scoped follow-up, not implied authority from reviewing a Realm. Snapshot candidate paths at start and resolve current state again before enforcement.

2. Use an explicit state machine: draft, active, completed or cancelled for campaigns; pending decision, approved/revoke_requested and applied/conflict/failed outcomes for items. A reviewer decision is evidence, not proof that revocation completed. Enforce reviewer permissions at read and decision time.

3. Represent direct and inherited access as separate paths. Revoking one mapping cannot be reported as removing all access when another path still exists; show remaining effective access through the existing resolvers. Last-owner and in-use protections remain active and yield an actionable conflict.

4. Apply decisions with current revision checks, idempotency and audit/outbox evidence through the owning service. External SCIM revocations remain pending until the provisioning worker confirms the target outcome. Never wrap external side effects in a claimed atomic SQL operation.

5. Require deliberate reviewer assignment and prevent self-approval by default for the same access item. Deadlines create reminders/escalation to campaign owners, not automatic access removal. Evidence exports are permission-filtered and exclude credentials; cancelled campaigns retain their decisions without undoing completed revocations.

### Interfaces and persistence

Add scoped campaign create/list/detail/start/close, reviewer assignment, item approve/revoke decisions and evidence export operations. Use existing membership/assignment/grant mutation services for enforcement; never provide a generic bypass delete endpoint.

Add campaigns, source snapshots, review items, reviewer assignments, append-only decisions and enforcement outbox/status records. Items reference explicit authority paths and source revisions; evidence contains safe IDs and display metadata without secret values.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Stale review snapshots can revoke newly changed authority; revalidate source revision and effective paths before enforcement.
- A review may say revoked while downstream work is pending; track decision and enforcement separately.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- SQLx/HTTP tests cover state transitions, reviewer isolation and self-review guards.
- Fixtures prove duplicate paths, stale revisions and last-owner constraints are represented correctly.
- Tests cover conflicts, retry, SCIM pending outcomes and immutable safe evidence.
- Browser tests cover reviewer workflow, failed enforcement and redacted export access.
