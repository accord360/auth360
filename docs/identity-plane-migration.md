> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Identity-plane migration

**This migration is complete.** It is recorded here as history and as the
reference for how a future corrective-forward migration in this area should
be shaped, not as pending work. The OpenSpec change
`separate-management-and-realm-identities` carried it; nothing in this
document describes code or configuration that still needs to change.

Read it when you need to interpret a preserved identifier, an
`identity_plane_provenance` row, or a parity report evidencing what the
backfill actually verified.

For the migration that preceded this one — Operators and Realm-owned Users
collapsing into a single Account/Workspace model — see the "before" column
below; that model is exactly what this migration replaced.

## What changed

Auth360 had briefly unified management and application identity into one
Account/Workspace model. This migration split it back into two identity
planes that are never substituted for one another, and introduced the Tenant
as the customer ownership boundary in place of Workspace:

| Concern | Before (unified) | After (two planes) |
| --- | --- | --- |
| Management human identity | `accounts` | `users`, `user_identifiers`, `user_credentials`, `user_sessions` |
| Customer ownership boundary | `customer_workspaces` | `tenants` |
| Management membership | `workspace_users` (identity + membership fused) | `tenant_user_mappings` (membership and lifecycle only — no identity, credential, or session) |
| Realm ownership | `realms.workspace_id` | `tenant_realm_mappings` (exactly one Tenant owner; a standalone Realm has no row) |
| Management Groups | `workspace_groups` | `groups` (Tenant-owned), `group_user_mappings` |
| Application human identity | `realm_user_subjects` (credential-free, pointed at a Workspace User) | `realm_users`, `realm_user_identifiers`, `realm_user_credentials`, `realm_user_sessions` — Realm-local, independently credentialed |
| Application access | `client_user_assignments`, `client_group_assignments` | `client_user_mappings`, `client_group_mappings` — reference Realm Users/Groups directly, no management identity in the path |
| Roles and grants | `management_roles`, `workspace_user_role_assignments`, `workspace_user_management_grants` | `roles`, `role_permission_mappings`, `user_role_mappings`, `group_role_mappings` |
| OAuth issuance | registered but not issued (no `/authorize` or `/token`) | live: `authorization_interactions`, `authorization_codes`, `refresh_families`, `refresh_tokens`, `issued_tokens` (see `docs/architecture.md`) |

The substantive behavior change is that a Realm User now has its own
identifier, credential, and session — independent of any management
identity — where a Realm subject previously had none at all and authenticated
only as whichever Workspace User it pointed at. See `docs/architecture.md`'s
"Two identity planes, not one" for why: a single polymorphic identity table
was rejected because sharing uniqueness, lifecycle, and session semantics
across the two planes is exactly the coupling this change removes.

## Migration sequence

Eight migrations carried it, in expand → backfill → cutover → cleanup order.
No published migration was edited; each phase is a new, forward-only file.

### 1. Expand

New structures are created **alongside** the unified model, which keeps
serving every request unchanged. Nothing is read, written, or dropped here.

| Migration | Creates |
| --- | --- |
| `20260817000001_expand_management_identity.sql` | `users` + 4 satellites, `tenants`, `tenant_user_mappings`, `tenant_realm_mappings`, `tenant_invitations`, `pending_user_signups`, `groups`, `group_user_mappings`, `resource_sets`, `resource_set_resource_mappings`, `roles`, `role_permission_mappings`, `user_role_mappings`, `group_role_mappings` — 19 tables, plus the seeded built-in roles (see `docs/management-authorization.md`) |
| `20260817000002_expand_realm_identity.sql` | `realm_users` + 4 satellites, `realm_credential_recoveries`, `realm_groups`, `realm_group_user_mappings`, `client_user_mappings`, `client_group_mappings`, `client_scope_mappings`, `realm_permissions`, `realm_roles`, `realm_role_permission_mappings`, `realm_user_role_mappings`, `realm_group_role_mappings` — 16 tables |
| `20260817000003_expand_oauth_protocol.sql` | `authorization_interactions`, `consent_decisions`, `authorization_codes`, `refresh_families`, `refresh_tokens`, `issued_tokens` — 6 tables, all verifier-only (no plaintext code/token storage) |
| `20260817000004_expand_migration_control.sql` | `bootstrap_state`, `identity_plane_migration_gate`, `identity_plane_parity_reports`, `identity_plane_provenance`, `plane_audit_events` — 5 tables; these control the cutover rather than serve traffic |

### 2. Backfill

`20260817000005_backfill_identity_planes.sql` copies the unified model into
the two new planes, in eleven numbered steps:

1. **Accounts become management Users** — identifier, credential, session,
   throttle, and pending-signup lifecycle preserved; legacy verifier bytes are
   inert under the new domain-separated mechanics (a session row is kept as
   lifecycle evidence, but its handle no longer resolves).
2. **Workspaces become Tenants**, and Workspace Users become
   `tenant_user_mappings` — membership only, not a second identity: "the
   central simplification of the change" per the migration's own comment.
   Pending/consumed signups and invitations keep their exact lifecycle.
3. **Realm ownership** — every Realm belonging to a Workspace gets a
   `tenant_realm_mappings` row; a standalone deployment (no Workspaces)
   produces none, which is the ownerless initialization standalone mode
   requires.
4. **Management Groups** copy into Tenant-owned `groups`, keeping the `grp_`
   identifier (both old and new tables share the prefix).
5. **Resource sets** are created from Workspace resource-set bindings.
6. **Roles** are copied with their *exact* permission sets — "the most
   consequential decision in the migration and it is deliberate" — rather
   than mapped onto the new built-in catalog, so a custom role's authority
   cannot silently shift during migration.
7. **Provenance** is recorded before role permissions are copied, because
   that copy resolves legacy roles through `identity_plane_provenance`.
8. **Role assignments become role mappings**, and direct management grants
   (`workspace_user_management_grants`, an arbitrary permission set per
   grant) become synthetic Tenant-owned roles plus mappings — the resource
   set is reused where the target already has one, and each grant's
   `expires_at` is preserved so no expiring authority silently becomes
   permanent.
9. **Realm subjects become Realm Users.** A subject was a credential-free
   pointer at a Workspace User; the identity underneath it (the management
   Account) does not carry over — the new Realm User starts `claim_required`
   with **no credential at all** and cannot authenticate until a verified
   recovery establishes one. The old identifier carries over unverified, so
   recovery has an address to send to.
10. **Application Groups and Client access** — a Workspace Group that held
    Client access becomes a Realm Group in each Realm where it held that
    access (a Group could do both jobs at once before; a Realm Group belongs
    to exactly one Realm now). Direct Client access collapses the Workspace
    User + Realm subject pair into a single Realm User reference, so there is
    no management identity left in the access path.
11. **Parity metrics** are computed and recorded (see below), and the gate
    advances to `backfilled`. Reads still use the unified model at this
    point — advancing here only records that the copy is available and
    verified; it is safe to sit in this phase indefinitely.

### 3. Cutover

`20260817000006_cutover_identity_planes.sql` takes `pg_advisory_xact_lock`,
requires the gate to already be `backfilled`, **recomputes every parity
metric a second time** (28 metrics — management User/identifier/credential/
session/auth-attempt counts, Tenant/mapping/invitation counts, resource-set
and role-mapping counts, Realm ownership and Realm User counts, a hard
assertion that migrated Realm Users hold zero credentials, Client access
counts, and role-permission-set equality), and records a second, durable
`identity_plane_parity_reports` row for each — durable evidence of the
measurement taken immediately before the new planes became authoritative,
not just the earlier backfill-time snapshot. The gate advances to `cutover`
only if every `required` metric's report shows `passed`; a single failing
metric aborts the migration and leaves the database in `backfilled`, where
it is safe to repair.

Making the new planes actually authoritative is a **separate, compile-time**
change, not something this migration does: `pub fn app()` in `lib.rs` calls
`identity_router` unconditionally (there was never a runtime flag choosing
between routers), so the switch is atomic by construction rather than a
feature-flag flip that could be half-enabled.

### 4. Cleanup

`20260817000008_cleanup_identity_planes.sql` requires the gate to already be
`cutover`, drops the legacy Workspace linkage columns and their
ownership-immutability triggers from the four Realm-owned tables shared
across both models (`realms`, `oauth_clients`, `resource_servers`, `scopes`),
then drops every superseded table outright — `accounts` and its five
satellites, `customer_workspaces`, `workspace_users`, the Workspace Group and
resource-set/role-assignment/grant families, `client_user_assignments`,
`client_group_assignments`, `client_allowed_scopes`, the legacy
`management_role_permissions`/`management_roles` pair, `realm_user_subjects`,
and dead schema nothing ever read (`legacy_realm_user_identity_mappings`,
`unified_audit_events`) — plus three migration-only helper functions with no
remaining caller. The gate advances to `cleaned`.

One inherited table is deliberately **not** dropped here even though it
predates this change: `management_permission_definitions` was created by the
original unified-identity migration, but the new plane's own
`role_permission_mappings.permission_code` still carries a live foreign key
into it. Dropping it would `CASCADE` straight through that constraint —
`DROP TABLE ... CASCADE` removes a dependent foreign key silently rather than
failing the way a plain `DROP TABLE` would — leaving future role/permission
mappings unchecked against the known permission-code catalog at the database
level, with no test surfacing the gap. It is retained alongside the other
durably-needed tables listed above rather than treated as superseded schema.

## The parity gate

`identity_plane_migration_gate` is a singleton row whose `phase` is one of
`expand → backfilled → cutover → cleaned`. Every phase transition is a
`WHERE phase = '<previous>'` conditional update that raises if it affects no
row, so a concurrent or repeated migration run cannot silently skip a phase
or double-advance it.

`identity_plane_parity_reports` is bounded by construction — a metric name,
an expected count, an actual count, a `passed` boolean, and a `required`
flag; never an identifier, email, credential, or verifier, because it is
durable evidence operators can read. A table `CHECK` enforces
`passed = (expected_count = actual_count)`, so a report can never assert a
passing metric while its own numbers disagree. A `required` metric that
fails blocks the phase transition that reads it; an advisory one is recorded
without blocking anything.

## Provenance

`identity_plane_provenance` is a permanent, one-to-one mapping from every
migrated legacy record (`account`, `workspace`, `workspace_user`,
`workspace_group`, `workspace_group_member`, `realm_user_subject`,
`account_session`, `workspace_resource_set`, `management_role`,
`workspace_user_role_assignment`, `workspace_group_role_assignment`,
`client_user_assignment`, `client_group_assignment`) to the new-plane row it
became, tagged with which plane (`management` or `application`) that row
lives in. It is retained through cleanup and forever: historical audit events
reference identifiers that no longer exist as live rows, and without this
table those events would become unattributable — see
`plane_audit::resolve_historical_actor` in `docs/architecture.md`'s audit
section, which reads it to resolve a pre-cutover actor without ever writing
back to the append-only `audit_events` table.

## Corrective-forward, not rollback

Application rollback after cutover is deliberately not supported. The
public contract and identity semantics changed — Tenant vocabulary replaced
Workspace vocabulary, and a Realm User is now a materially different thing
from a Realm subject — so reverting the database would mean re-introducing
identity and authorization shapes the new code no longer understands. If a
defect appears after cutover, the response is a new corrective forward
migration and/or application fix, never `DOWN` migrations or a database
restore to a pre-cutover snapshot. Before cutover, this is not a
consideration: the previous application keeps using the legacy tables
untouched while expand/backfill structures sit unused, so the only
irreversible step in the whole sequence is the cutover transition itself.

## What survived cleanup, and why

- `audit_events` and `audit_event_identity_migration_provenance` — audit
  history from *before* the unified-identity migration (the one this
  migration's own "before" column describes).
- `identity_plane_provenance` — this migration's legacy-to-new-plane mapping
  (above).
- `identity_plane_parity_reports` and `unified_identity_migration_reports` —
  durable parity evidence from this migration and the one before it.
- `unified_identity_cutover_state` — the prior migration's own completion
  record.
- `identity_plane_migration_gate` — advanced to `cleaned` rather than
  dropped, so readiness has one durable source of truth for migration phase
  across the deployment's lifetime.

None of these carry credentials, tokens, or secret material — only bounded
counts, booleans, and opaque historical identifiers.

## Fixtures and tests

`apps/auth360-api-old/tests/identity_plane_schema.rs` (15 tests) proves
uniqueness, mapping-pair validity, and cross-Tenant/cross-Realm/cross-plane
constraint violations are rejected at the database. A migration-history
fixture applies all 16 previously-published migrations unchanged before this
change's own, asserting no two migrations share a checksum, so an edit to a
published file is detectable.

`apps/auth360-api-old/tests/identity_plane_backfill.rs` seeds a populated fixture
— Users, credentials, sessions, pending signups, invitations, Groups, role
assignments, direct grants, and Client access — then runs the real backfill
migration and asserts every required parity metric passes. A separate
cutover-parity fixture seeds a legacy Tenant with both a direct role
assignment and a Group-derived one over two distinct built-in roles and
asserts `effective_permissions` resolves to *exactly* the legacy permission
set on each path post-migration — proving the change neither dropped nor
widened authority.

Two full-history tests close the loop: a clean install reaches `cleaned` with
the legacy schema never having existed, and a populated legacy database
(seeded before any migration runs) is driven through expand, backfill,
cutover, and cleanup in sequence, asserting migrated identities and their
resolved authority survive cleanup intact and this database's own provenance
and parity evidence were retained.
