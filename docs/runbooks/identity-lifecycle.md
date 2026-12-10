> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Identity lifecycle integrity and cleanup

The API enforces OAuth references within their Realm, User and refresh family.
Management identities remain separate from Realm identities in both deployment modes.

## Upgrade existing databases

Back up and verify restore before the upgrade. Use the candidate release's maintenance
binary against the existing database **before starting the new API** (startup applies
embedded migrations). Supply `DATABASE_URL` through the process environment; the
maintenance binary does not load `.env` files.

```sh
cargo run --locked -p auth360-api-old --bin lifecycle-maintenance -- preflight
```

This read-only command reports seven relationship names and invalid-row counts. It
exits unsuccessfully if any count is nonzero. The same report is available as SQL in
[identity-lifecycle-preflight.sql](../../apps/auth360-api-old/sql/identity-lifecycle-preflight.sql).
No subject IDs, session handles, token material or connection URLs are printed.

For a nonzero count, stop the rollout and investigate the named relationship on a
restricted database copy. Establish the intended owner from authoritative records
and audit evidence. Do not guess from matching emails or reassign an authorization
to make a foreign key pass. Review explicit revocation/quarantine or other remediation
with the data owner, preserve evidence, then repeat preflight. This migration never
silently repairs ownership or deletes inconsistent rows.

Migrations `20261021000005` and `20261021000006` add contextual candidate keys, validated composite foreign
keys, session/User invalidation triggers, cleanup indexes and progress metadata.
Nullable pre-login interactions and machine-issued tokens without a human subject
remain valid. A present issued-token family pointer requires a subject, closing
PostgreSQL MATCH SIMPLE NULL bypass. Optional issued-token family/key pointers clear when their referenced
retired records are deleted; issuance records themselves remain.

Index construction and constraint validation scan existing tables and acquire DDL
locks. Schedule an appropriate maintenance window on large installations; assess
lock duration on a production-sized restore. Preflight does not substitute for that
capacity rehearsal. On failure, the migration transaction rolls back; correct the
reported cause and retry. Never edit a migration already applied to any shared DB.
Rollback means stopping cleanup and deploying a compatible application, followed by
a corrective forward migration if required. Never restore revoked authority.

## Revocation and token validation

Management sessions require an active management User, matching security revision,
and an unrevoked, unexpired session. Realm sessions additionally require a current
password credential in the current password-only implementation. Password expiry,
User disable, credential recovery and security revision changes fail closed.

Realm User disable/revision changes invalidate existing sessions and refresh families
in the same transaction. Session revocation invalidates its families, including logout
and administrative SQL. API mutations acquire the Realm authority lock before User,
session and family locks, serializing with code exchange and refresh issuance. Direct
SQL must use that same order; retry a deadlock victim as a whole transaction. Audit
attribution remains with the owning identity plane and commits with API mutations.

Introspection and UserInfo recheck current Realm, Client, User, session, credential
and family state for delegated tokens. Introspection remains usable by an
authenticated Client when new issuance is unready, including after the last active
User is disabled. Machine tokens use their Client and issuance
record without a human entitlement. Missing required context is inactive. Revocation
does not alter an already-issued JWT's signature or expiry: an application validating
only the JWT offline can continue accepting it until expiry. Use authenticated
introspection when immediate online revocation enforcement is required.

## Cleanup configuration

Cleanup is disabled by default. These validated environment variables apply in both
modes; invalid values fail startup:

| Variable | Default | Allowed |
| --- | --- | --- |
| `AUTH360_IDENTITY_CLEANUP_MODE` | `disabled` | `disabled`, `dry_run`, `apply` |
| `AUTH360_IDENTITY_CLEANUP_INTERVAL_SECONDS` | `300` | 10–86400 |
| `AUTH360_IDENTITY_CLEANUP_BATCH_SIZE` | `100` | 1–1000 rows across the whole batch |
| `AUTH360_IDENTITY_CLEANUP_RETENTION_DAYS` | `30` | 1–3650 days after the eligibility horizon |

Start with `dry_run`, review counts and backup/restore readiness, then explicitly
choose `apply` to enable deletion. The API owns the worker; no additional service,
public maintenance route or UI credential exposure is added. API shutdown on SIGINT
or SIGTERM cancels the worker and rolls back an unfinished batch.

The operator command runs one bounded batch. The default command is always dry-run,
even if the worker environment says `apply`:

```sh
cargo run --locked -p auth360-api-old --bin lifecycle-maintenance -- cleanup
# Explicit destructive operation, after backup and count review:
cargo run --locked -p auth360-api-old --bin lifecycle-maintenance -- cleanup --apply
```

A dry-run changes only progress metadata. Counts are bounded candidate counts, not
whole-database totals. Each invocation rotates its starting record class to avoid
starvation. Repeat batches to drain a backlog; rows remaining after interruption
are discovered again, without an offset that could skip them.

## Retention by record class

Eligibility uses a cutoff of current time minus configured retention. The later of
expiry and terminal consumption/revocation is used where applicable.

| Record class | Eligibility and retained evidence |
| --- | --- |
| Authorization interactions | Expiry/consumption before cutoff |
| Authorization codes | Expiry/consumption before cutoff, and every family for the same Client/session past its complete horizon |
| Refresh generations | Whole family's latest refresh expiry, issued-access expiry, session expiry, creation and revocation all before cutoff |
| Refresh families | Same whole-family horizon, with no remaining refresh generations |
| Consent decisions | Old revoked decisions or old denials; active approvals remain |
| Signup verifications, credential recoveries | Expiry/consumption before cutoff |
| Invitations | Expiry/activation/revocation before cutoff |
| Authentication/signup rate-limit attempts | Window start and any blocked-until time before cutoff |
| Management and Realm sessions | Expiry/revocation before cutoff; no audit/provenance reference; Realm sessions also have no remaining interaction/code/family reference |

Consumed refresh roots and codes survive while descendants or related access tokens
can still be valid, plus the retention horizon. Replay-family revocation therefore
continues to work. Revoking a live lineage does not make it immediately eligible.
Audit history, migration provenance, issuance records, credentials and identity rows
are excluded. Sessions referenced by immutable audit or migration provenance are
intentionally retained; cleanup does not promise to remove all old sessions.

## Progress, failures and replicas

A transaction-scoped PostgreSQL advisory lock permits one batch across replicas.
Other workers skip while it is held and share the last-attempt cadence. Deletion and
progress commit atomically. A batch selects at most the global row budget, skips
locked candidates, and sets a two-second lock timeout and ten-second per-statement
timeout. PostgreSQL statement timeouts bound work; the row budget bounds deletion,
not total scanned rows. Monitor query plans and backlog on your data volume.

Startup logs show the configured worker mode. The progress row describes the last
executed batch (its mode can differ after cleanup is disabled). Internal aggregate
status is available to operators through:

```sql
SELECT mode, last_attempt_at, last_success_at, last_error_at,
       consecutive_failures, next_class, last_report
FROM identity_cleanup_state WHERE singleton = TRUE;
```

Logs record aggregate batch counts and failures. No verifiers or handles are status
fields. Failure recording is bounded, retries back off exponentially up to one day,
and restart rescans remaining candidates. Health/readiness HTTP contracts stay
compatible; inspect this progress row and logs for cleanup health. Alert on repeated
failures, stale success timestamps or persistent backlog. Cleanup failure never
relaxes session, refresh or introspection checks. Set mode to `disabled` and restart
to stop scheduled cleanup; previously deleted expired records require a reviewed
restore procedure, never automatic reactivation.

## Console deletion and retention

Console Delete retires Realm users and OAuth clients irreversibly. Remove blocking
group memberships, role grants, client access assignments and allowed scopes
first. Intrinsic credentials and callbacks do not require manual removal.
Group, role and resource server deletion retain their dependency restrictions.

Retired users and clients disappear from active directories and cannot
authenticate or be reactivated. Deletion preserves historical rows, consumes
pending authorization/recovery state and revokes credentials, sessions and
refresh families atomically with its audit event. Existing access tokens
validated offline remain usable until normal expiry. Recreating an email or
client name creates a distinct identity without inherited grants or credentials.

This does not add physical identity erasure to the cleanup worker. Cleanup
continues to process its existing expired authentication artifacts. Deploy the
retirement migrations and API before the web UI. Keep a tombstone-aware API
deployed once retirement has been used; rollback to an older binary is
unsupported. Apply fixes forward rather than restoring retired identities.
