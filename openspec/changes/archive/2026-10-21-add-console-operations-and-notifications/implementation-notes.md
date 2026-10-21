# Implementation assumptions

The console resource redesign is archived and its accepted `console-resource-pages`
and `management-console-usability` specifications are present. The shared inset shell,
resource compositions and request-local state are implemented. The resource scope
entitlement implementation is also present; operations do not alter its cutover gate.

Only a new additive embedded migration is introduced. Existing migrations, identity
records, session verifiers and audit history are unchanged. Session metadata is
projected from authoritative session tables. Realm session revocation uses the same
Realm ownership/permission boundary in both modes and revokes refresh families in the
same transaction. Management account sessions are accessible only by their owner.

Notification outbox rows are enqueued by the audit insert trigger in the originating
transaction. Inbox requests drain a bounded batch with `FOR UPDATE SKIP LOCKED`, so
retries and concurrent API replicas need no external queue or worker configuration.
Delivery is on demand; the visible console polls at a bounded interval. Unread counts
are computed after current source authorization, rather than trusting stored access.
Condition-based setup notices are reconciled with current Realm readiness on reads.
No email/push delivery or external deployment is part of this change.
