## Why

As Organization memberships, application assignments and agent connection grants grow, enterprises need a repeatable way to review who retains access and revoke it safely. Reviews must be based on real current authorization and retain evidence of decisions and enforcement outcomes.

## What Changes

- Add scoped review campaigns for Organization memberships, application assignments and connection grants.
- Assign authorized reviewers, capture decisions/evidence and show direct versus inherited authority paths.
- Apply approved revocations through existing domain services with revision and last-owner safeguards.
- Expose campaign/item resource pages, due notifications, progress and exportable redacted evidence.
- Non-goals: Certification claims, automatic policy decisions by an AI model, silently removing all inherited paths, and restoring access simply because a campaign is reopened.

## Capabilities

### New Capabilities

- `enterprise-access-reviews`: Enterprise access review campaigns and revocation evidence.

### Modified Capabilities

None. Existing token issuance and management authorization remain distinct from these additive runtime capabilities.

## Impact

- API/contracts: Add scoped campaign create/list/detail/start/close, reviewer assignment, item approve/revoke decisions and evidence export operations. Use existing membership/assignment/grant mutation services for enforcement; never provide a generic bypass delete endpoint.
- Database: Add campaigns, source snapshots, review items, reviewer assignments, append-only decisions and enforcement outbox/status records. Items reference explicit authority paths and source revisions; evidence contains safe IDs and display metadata without secret values.
- Web: extend the shared list/detail/create/edit pattern; keep secrets out of loaders, browser caches, notification content and inspectors.
- Runtime/deployment: vault-backed credentials, bounded provider HTTP and background processing with explicit readiness and health; rollout follows implemented dependencies.

## Delivery Order and Dependencies

Implement after [add-enterprise-scim-provisioning](../add-enterprise-scim-provisioning/proposal.md), [add-agent-credential-broker](../add-agent-credential-broker/proposal.md), [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). Dependency links control delivery order; they do not imply implementation is already complete. The dashboard is the first milestone.

## Code-state reconciliation — 2026-10-21

Blocked on SCIM provisioning and broker grants. Current Realm Role/Client resolvers, audit, management notices and lifecycle protections are delivered; campaigns, reviewer decisions and enforcement records are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
