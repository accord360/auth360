# Unified Account and Workspace User migration

**This migration is complete.** It is recorded here as history, not as pending
work. The OpenSpec change `unify-workspace-users-and-app-assignments` was
archived on 2026-08-16, and the legacy tables it replaced have been dropped from
the schema. Nothing in this document describes code or configuration that still
needs to change.

Read it when you need to interpret an old audit row, a preserved `usr_`
identifier, or one of the provenance tables that outlived the cutover.

## What changed

Auth360 previously had two unrelated human identity models: global *Operators*
who administered the platform, and Realm-owned *Users* who authenticated to
applications configured inside a Realm. Each had its own credentials, sessions,
and lifecycle.

Both were replaced by one model:

| Concern | Before | After |
| --- | --- | --- |
| Console human identity | `operator_principals` | `accounts` |
| Console email/password | `operator_email_identifiers`, `operator_credentials` | `account_identifiers`, `account_password_credentials` |
| Application human identity | Realm `principals` + `users` | `workspace_users` + `realm_user_subjects` |
| Application email/password | `user_identifiers`, `user_password_credentials` | the same Account credential; no per-Realm login exists |
| Customer membership | `customer_workspace_memberships.operator_id` | `workspace_users` |
| Administration | `operator_roles`, `operator_role_assignments`, `management_access_grants` | `management_roles`, `workspace_user_role_assignments`, `workspace_user_management_grants` |
| Application access | Realm User existence | an explicit `client_user_assignments` row |

The last row is the substantive behavior change: existing in a Realm no longer
implies access to anything in it. Application access became an explicit
relationship, independent of management authority in both directions.

Realm, Client, Resource Server, Scope, signing-key, redirect, and credential
tables stayed Realm-owned throughout. Their Workspace keys are the database
boundary that validates User, subject, role, and assignment relationships.

## Migration sequence

Four migrations carried it, in expand/backfill/contract order:

| Migration | Role |
| --- | --- |
| `20260815000002_add_unified_workspace_identity.sql` | Created the Account/Workspace User schema and backfilled from Operator and Realm User records |
| `20260815000003_finalize_unified_identity_cutover.sql` | Dropped the Operator tables and the console OAuth/BFF state |
| `20260815000004_drop_realm_owned_human_identity.sql` | Dropped `principals`, `users`, and the Realm-owned credential and session tables |

`unified_identity_cutover_state` records completion. `/ready` returns
`503` until it reports `phase='complete'` with `cleanup_completed`, so a
half-migrated database fails closed rather than serving partial identity.

## What the cutover removed

Beyond the identity tables, the cutover dropped the entire console OAuth
surface: `oauth_authorization_interactions`, `oauth_authorization_codes`,
`operator_access_tokens`, `operator_refresh_families`,
`operator_refresh_tokens`, `operator_sessions`, `console_login_attempts`, and
`console_bff_sessions`.

Nothing replaced the authorization-code flow. Console sign-in is now Account
password authentication returning an opaque `acs.` session handle, and Auth360
currently has no `/authorize` or `/token` endpoint at all. See
[`management-authorization.md`](management-authorization.md).

The legacy public and management routes are likewise gone: `/operator-signups*`,
`/operator-access/*`, `/operator-context`, `/operator-session*`, `/operators/*`,
`/operator-console/sessions/*`, Realm `/users*`, Realm User `/sessions*`, and
Realm/Client `/access-grants*`. Management resources are now Workspace-scoped
under `/v1/workspaces/...`.

## What survived, and why

These tables were deliberately retained after cleanup:

- `legacy_realm_user_identity_mappings` — maps each preserved `usr_` identifier
  to its Workspace User. A Realm names a person through `realm_user_subjects`,
  which keeps the original `usr_` ID so audit rows and protocol references
  emitted before the migration stay meaningful.
- `audit_event_legacy_identity_provenance` — records which pre-migration audit
  events referred to an Operator or Realm User, so old evidence remains
  attributable without rewriting append-only rows.
- `unified_identity_migration_reports` — the recorded counts and outcomes of the
  backfill.
- `unified_audit_events` — the Workspace-scoped audit stream, keyed by Account
  and Workspace User rather than Operator and session.

## Permission code mapping

`ConsolePermission` previously used underscore codes. The mapping applied during
the migration was one-to-one:

- `*_read` became `*:read`
- `*_manage` became `*:write`
- explicit actions such as `revoke`, `revoke_all`, and `rotate` kept their
  action name after the colon

Only canonical codes are stored. `ConsolePermission::from_compatible_code()`
still accepts both forms, so an older caller continues to parse.

## Fixtures

The deterministic legacy seed at
`apps/auth360-api/tests/fixtures/unified_identity_legacy.sql` covers one Operator
in multiple Workspaces, Realm Users in multiple Realms, duplicate email text
across both identity planes, an unknown-email invitation, disabled identity
state, and existing session and audit references.

`tests/unified_identity_legacy_fixture.rs` loads it after the legacy migrations
and before the unified migration, then asserts backfill, isolation, retry, and
provenance behavior. That test is why the pre-cutover migrations must stay
byte-identical: it stages the schema partway through the sequence on purpose.
