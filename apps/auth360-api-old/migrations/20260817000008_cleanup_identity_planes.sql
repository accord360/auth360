-- Cleanup phase: remove the legacy Account/Workspace identity model now that no code reads or
-- writes it. This is deliberately a forward-only, one-way migration — it runs only after cutover
-- has been live long enough that no supported deployment still needs the legacy tables, per the
-- expand/backfill/cutover/cleanup plan in openspec/changes/separate-management-and-realm-identities.
--
-- What survives, and why: `audit_events` and `audit_event_identity_migration_provenance` (audit
-- history from before the unified-identity migration), `identity_plane_provenance` (this change's
-- own legacy-to-new-plane mapping), `identity_plane_parity_reports` and
-- `unified_identity_migration_reports` (durable parity evidence from both migrations),
-- `unified_identity_cutover_state` (the prior migration's own completion record),
-- `identity_plane_migration_gate` (advanced to `cleaned` below, not dropped, so readiness keeps a
-- single source of truth for migration phase), and `management_permission_definitions` (seeded by
-- the legacy migration, but still the live FK target of the new plane's own
-- `role_permission_mappings.permission_code` — see `20260817000001_expand_management_identity.sql`
-- — so it is not superseded schema despite predating this change). None of these carry
-- credentials, tokens, or secret material — they are bounded counts, booleans, permission-code
-- catalog rows, and opaque historical identifiers.
--
-- Everything else here is either fully superseded (Account -> User, Workspace -> Tenant, Workspace
-- User -> Tenant User mapping, Workspace Group -> Group, legacy role/grant tables -> roles and
-- *_mappings, Realm subject -> Realm User, Client legacy assignments -> Client *_mappings) or dead
-- schema that a prior migration created but nothing ever wrote to (`unified_audit_events`) or read
-- outside its own backfill statement (`legacy_realm_user_identity_mappings`).

SELECT pg_advisory_xact_lock(360202608170008);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM identity_plane_migration_gate
        WHERE singleton = TRUE AND phase = 'cutover'
    ) THEN
        RAISE EXCEPTION 'identity-plane cleanup requires the cutover phase';
    END IF;
END $$;

-- The ownership-immutability trigger reads `NEW.workspace_id`/`OLD.workspace_id`. Dropping the
-- column does not rewrite the trigger body, so it has to go first - otherwise every update to
-- these tables fails at runtime with "record has no field", which no schema check would catch.
DROP TRIGGER realms_ownership_immutable ON realms;
DROP TRIGGER oauth_clients_ownership_immutable ON oauth_clients;
DROP TRIGGER resource_servers_ownership_immutable ON resource_servers;
DROP TRIGGER scopes_ownership_immutable ON scopes;
DROP FUNCTION reject_management_ownership_mutation();

-- The legacy Workspace linkage columns on shared Realm-owned tables. Dropping the column also
-- drops the foreign key it carried, which is what makes the table drops below possible without
-- naming every dependent constraint.
ALTER TABLE realms
    DROP COLUMN workspace_id CASCADE,
    DROP COLUMN created_by_account_id CASCADE,
    DROP COLUMN created_by_workspace_user_id CASCADE;
ALTER TABLE oauth_clients
    DROP COLUMN workspace_id CASCADE,
    DROP COLUMN created_by_account_id CASCADE,
    DROP COLUMN created_by_workspace_user_id CASCADE;
ALTER TABLE resource_servers
    DROP COLUMN workspace_id CASCADE,
    DROP COLUMN created_by_account_id CASCADE,
    DROP COLUMN created_by_workspace_user_id CASCADE;
ALTER TABLE scopes
    DROP COLUMN workspace_id CASCADE,
    DROP COLUMN created_by_account_id CASCADE,
    DROP COLUMN created_by_workspace_user_id CASCADE;

-- The legacy tables themselves. `CASCADE` only reaches constraints between tables in this same
-- list — nothing in the retained schema references any of them after the column drops above — so
-- it removes no data outside what this statement already names.
--
-- `management_permission_definitions` is deliberately absent from this list: dropping it here
-- would `CASCADE` straight through the new plane's own `role_permission_mappings.permission_code`
-- foreign key, silently removing that constraint (a `DROP TABLE ... CASCADE` drops dependent
-- constraints without error, it does not fail the way `DROP TABLE` alone would) rather than
-- failing loudly. That would leave future role/permission-mapping inserts unchecked against the
-- known permission-code catalog with no test surfacing the gap. See the retained-tables note above.
DROP TABLE IF EXISTS
    account_auth_attempts,
    account_signup_attempts,
    pending_account_signups,
    account_sessions,
    account_password_credentials,
    account_identifiers,
    account_refresh_tokens,
    account_refresh_families,
    workspace_invitation_management_grant_permissions,
    workspace_invitation_management_grants,
    workspace_invitation_role_assignments,
    workspace_membership_invitations,
    workspace_user_management_grant_permissions,
    workspace_user_management_grants,
    workspace_group_role_assignments,
    workspace_user_role_assignments,
    workspace_resource_set_bindings,
    workspace_resource_sets,
    workspace_group_members,
    workspace_groups,
    client_user_assignments,
    client_group_assignments,
    client_allowed_scopes,
    management_role_permissions,
    management_roles,
    realm_user_subjects,
    legacy_realm_user_identity_mappings,
    unified_audit_events,
    workspace_users,
    accounts,
    customer_workspaces
CASCADE;

-- Migration-only helper functions with no remaining caller: `backfill_unified_identity` ran once
-- from its own migration, `canonical_management_permission_code` only ever translated legacy
-- permission codes for that same backfill, and `reject_unified_audit_event_mutation` guarded a
-- table just dropped above (whose own trigger went with it, but the function survives a table
-- drop and would otherwise become unreachable dead code rather than being removed).
DROP FUNCTION IF EXISTS backfill_unified_identity();
DROP FUNCTION IF EXISTS canonical_management_permission_code(TEXT);
DROP FUNCTION IF EXISTS reject_unified_audit_event_mutation();

UPDATE identity_plane_migration_gate
SET phase = 'cleaned', updated_at = NOW()
WHERE singleton = TRUE AND phase = 'cutover';
