> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Console operations

The console, Tenant overview and Realm overview display current, authorized
resource counts and recent activity. Each summary distinguishes a count of zero,
missing permission and a temporary source failure. Refresh retries the affected
projection; the API remains the authority for every read. Realm setup uses the
existing onboarding checklist and protocol readiness gate, including scope cutover.

## Activity

Managed installations expose `GET /tenants/{tenant_id}/overview` and
`GET /tenants/{tenant_id}/audit-events`. Both modes expose the same Realm operations
under their existing Realm prefix. Activity supports `event_type`, `outcome`,
`limit` (1–100, default 25) and `cursor`. Cursors bind the collection, caller,
Tenant/Realm and filters and order by `(occurred_at, id)` descending.

Activity contains event type, outcome, time, target kind and explicitly attributed
management or application actor IDs. It never returns session handles, verifiers,
credentials or arbitrary audit metadata. Audit-read permission is required at the
requested scope and rechecked for each event's Realm/Client context. A Tenant
membership alone does not authorize all its Realm events.

## Sessions

The account menu opens **My Sessions**. `GET /account/sessions` lists only the
current management User's safe session metadata. No Tenant role permits reading
another management User's global sessions. Revoke one using
`POST /account/sessions/{session_id}/revoke`, or revoke all using
`POST /account/sessions/revoke-all`. Revoking the current session requires signing
in again. Confirmation precedes each UI revocation.

Realm User detail pages contain the equivalent session table. Under either Realm
prefix, use `GET /users/{realm_user_id}/sessions`,
`POST /users/{realm_user_id}/sessions/{session_id}/revoke` and
`POST /users/{realm_user_id}/sessions/revoke-all`. These require respectively
`user_session:read`, `user_session:revoke` and `user_session:revoke_all` over that
Realm. API-projected capabilities control the buttons; mutation authorization is
checked again in the transaction. Revocation also ends the selected session's
refresh families without changing unrelated sessions. Already issued JWTs remain
subject to their existing verifier/introspection and expiry semantics.

Session pagination uses `authenticated_at` and ID, with the same page bounds and
context binding as activity. The API returns authentication method, sign-in and
last-activity times, expiry, revocation and the current-account-session indicator.
It never returns stored authentication material.

## Notification inbox

The header bell displays the authorized unread count and opens the inbox at
`/account/notifications`. Read state survives refresh, logout and signing in again.
Use `GET /account/notifications`,
`POST /account/notifications/{notification_id}/read` and
`POST /account/notifications/read-all`. Notifications are recipient-owned; source
authorization is rechecked for list, count and read actions. Source links use local
resource routes, whose loaders independently authorize access again. Lost authority
removes a notice from the visible list and unread count.

Security notices originate from failed/denied audit events and committed revocation,
credential, recovery, disablement and signing-key events. An audit insert trigger
queues the event in the same transaction. Inbox requests deliver up to 100 pending
source events using `FOR UPDATE SKIP LOCKED`. Recipient/source uniqueness makes
retries and concurrent replicas safe. There is no separate queue service or worker
configuration. Delivery occurs when an inbox is requested; it is not push delivery.

Setup notices are derived from current Realm protocol readiness and resolve when
that condition clears. Immediate UI toasts do not create persistent notices. The
visible console refreshes projections every 30 seconds and pauses interval refresh
while hidden. Initial summaries and unread metadata are rendered by SSR. Failures
show retry actions and suppress stale detail displays.

## Rollout and verification

Migration `20261021000004_add_console_operations.sql` is additive and runs through
normal embedded migrations. It adds notification rows, per-recipient read state,
an outbox and an audit insert trigger. Existing audit/session rows and migration
checksums are unchanged. No historical security alerts are guessed or backfilled;
setup state is derived on demand. All replicas use the same PostgreSQL database.

There are no new environment variables or external services. Apply migrations
before serving the new API and UI. If reverting application exposure, leave these
forward-only tables and triggers in place; do not restore revoked sessions or
refresh authority. Monitor request/database failures and pending outbox age during
rollout. No external deployment is performed by repository validation.

Run the normal [API checks](../apps/auth360-api-old/README.md#contracts-and-checks),
[frontend checks](../apps/auth360-web-old/README.md#verify-and-build) and
[isolated production browser harness](migrations/ui-migration.md#reproducible-production-verification).
The operations journey covers both deployment modes and the new account pages.
