# Implementation assumptions

The console operations prerequisite is implemented, verified and archived; accepted
`console-operations` specifies safe session administration and atomic notification
outbox effects. Its session tables and revocation controls remain compatible.
Scope entitlement issuance is already present; this change preserves the pending
cutover gate and its reviewed operator finalization.

The new migration is forward-only and runs a safe count-only context preflight before
any schema changes. Existing ownership is never reassigned. Validate the draft SQL in
isolated fixture databases before publishing it into the embedded migration directory;
never edit a migration that the local development watcher may already have applied.

Cleanup is disabled by default. Explicit dry-run/apply configuration controls an
API-owned worker and an operator CLI; no cleanup endpoint is added. The worker uses
bounded global row budgets, advisory locking and persisted class rotation/progress.
Whole-lineage expiry (sessions, all refresh generations and issued access tokens)
precedes the retention window. Audit/provenance-linked sessions are retained; neither
audit nor migration evidence is automatically deleted. Existing HTTP contracts and
shared management/standalone UI routes remain compatible.


The final migration review found the optional issued-token family FK needed an
explicit non-null subject guard: PostgreSQL MATCH SIMPLE otherwise skips a
composite FK containing NULL. This is a separate forward migration (`00006`),
preserving the checksum of published `00005`; valid machine rows keep both fields
NULL. Direct SQL tests cover this bypass and valid pre-login interactions.

Introspection does not require readiness to issue new tokens. Disabling the last
active Realm User can make issuance unready, but authenticated Clients must still
receive an inactive answer for existing revoked authorization. Signature, Realm,
Client and current lifecycle checks remain enforced; no token is issued there.
