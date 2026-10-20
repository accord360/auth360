## Why

The console home is mainly a navigation page, audit history is write-only, and administrators cannot selectively manage Realm sessions. Real operational data and actionable notifications are needed for an administration dashboard.

## What Changes

- Add permission-filtered overview summaries and actionable Realm readiness tasks using real state.
- Add cursor-paginated audit history and safe session metadata, with selective and all-session revocation.
- Add a persistent in-app notification center with unread counts, read actions, resource links and deduplicated security/setup alerts.
- Use the full-width shell and resource pages; preserve separate management and Realm attribution.
- Non-goals: Email/push notification delivery, invented traffic charts, third-party analytics, and authentication methods owned by later changes.

## Capabilities

### New Capabilities

- `console-operations`: Operational dashboards, activity, sessions and notifications.

### Modified Capabilities

None. Existing behavior remains applicable unless the new capability explicitly adds an authorized operation.

## Impact

- API/contracts: Add GET overview and audit-events operations under authorized Tenant/Realm contexts; add Realm User session list/revoke operations and own management account session operations. Add GET /account/notifications, POST /account/notifications/{id}/read and POST /account/notifications/read-all. Responses contain cursor-paginated safe metadata and no handles or verifiers.
- Database: Add notification records and per-recipient read state with context, deduplication key, lifecycle and version; existing plane_audit_events and session tables remain authoritative. Add transactional outbox delivery for event-driven notifications.
- Web: extend the full-width shell and list/detail/new/edit pattern through typed Start server functions; retain native sensitive documents and safe SSR projections.
- Deployment: additive migrations/configuration and managed/standalone parity; no external deployment is performed by this proposal.

## Delivery Order and Dependencies

Implement after [redesign-console-resource-experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md). These dependencies are cross-change delivery gates, not evidence of implementation approval. The UI redesign remains the first milestone.
