## Context

See [proposal.md](proposal.md) for motivation and scope. This change follows [redesign-console-resource-experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md). It is a cross-cutting API/persistence/console change; no application implementation is included in these planning artifacts.

## Goals / Non-Goals

**Goals:** Operational dashboards, activity, sessions and notifications, through API-owned authorization and contracts with managed/standalone parity.

**Non-Goals:** Email/push notification delivery, invented traffic charts, third-party analytics, and authentication methods owned by later changes.

## Decisions

1. Dashboard aggregation lives in the API and checks each requested resource permission; unavailable sections are distinguished from zero counts. Use setup/readiness, resource counts and recent attributed activity first; do not advertise unavailable metrics.

2. Session revocation checks existing user_session permissions and invalidates relevant refresh families transactionally. Expose own account sessions separately from Tenant authority; a Tenant administrator must not inspect global sessions merely because someone is a Tenant member.

3. Audit reads are append-only projections with allowlisted filters, stable (occurred_at,id) cursors, target context and current permission checks. The user-facing activity feed is a projection of actual events, never a browser-invented record.

4. Notifications distinguish personal account notices from Tenant/Realm notices. Resolve recipients and authorize source data before delivery, and recheck authorization at read and click time. A persisted notice never becomes an alternate route to inaccessible resource names.

5. Use idempotent outbox processing and a unique recipient/source/dedup key. Generate or resolve condition-based setup notices from current state; resolved notices disappear from actionable counts. Toasts describe immediate operations and do not automatically create durable notifications.

6. Use SSR for initial summaries/unread count and bounded refresh while the console is visible; no WebSocket dependency. Both console modes use the same Realm services.

### Interfaces and persistence

Add GET overview and audit-events operations under authorized Tenant/Realm contexts; add Realm User session list/revoke operations and own management account session operations. Add GET /account/notifications, POST /account/notifications/{id}/read and POST /account/notifications/read-all. Responses contain cursor-paginated safe metadata and no handles or verifiers.

Add notification records and per-recipient read state with context, deduplication key, lifecycle and version; existing plane_audit_events and session tables remain authoritative. Add transactional outbox delivery for event-driven notifications.

### Runtime boundaries

Owning Axum handlers keep DTOs, concrete SQLx queries and domain authorization together. Export both OpenAPI modes and consume generated TypeScript through server-only Start functions. Thin routes use the dashboard resource-page compositions. UI loaders return safe display projections only; credential-bearing forms remain native, no-store and non-hydrated. Security mutations and their audit/outbox records commit together. API errors preserve non-disclosure and safe request correlation.

## Risks / Trade-offs

- Notification fan-out could leak resource names after revocation; filter reads and previews against current authority.
- A summary may fail while other sections work; return section availability and retryable errors without replacing failures with zero.
- Additive configuration and schema increase rollout complexity; validate old rows and defaults, stage migrations before new readers and fail closed on unavailable required capabilities.

## Migration Plan

1. Complete and validate prerequisite changes, then introduce additive schema/contracts and runtime configuration.
2. Backfill only derivable metadata; do not infer identities or authorizations from matching email addresses. Verify constraints and existing password/OAuth journeys before enabling new entry points.
3. Enable the API and dashboard slice together after focused fixtures and production-built browser tests pass. Preserve both deployment modes and document environment/operational settings.
4. Roll back feature exposure using configuration and compatible application versions; shared database migrations are forward-only. Never reverse credential rotation or restore revoked authority as a rollback mechanism.

## Validation

- HTTP tests prove permission filtering, stable pagination, empty state and redaction.
- Tests prove selective revoke, all-session revoke, family invalidation and Tenant isolation.
- SQLx tests prove rollback, deduplication, read ownership and concurrent delivery.
- Browser journeys prove read persistence, safe deep links and actionable loading/error states.
