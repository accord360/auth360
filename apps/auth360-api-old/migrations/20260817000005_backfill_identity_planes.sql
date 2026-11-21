-- Backfill phase: copy the Account/Workspace model into the two identity planes.
--
-- This migration only writes to the tables created by the expand phase. It reads the legacy model
-- and leaves it completely untouched, so the previous application keeps working afterwards and
-- this phase is safe to sit in indefinitely. Reads switch at the cutover migration, and only once
-- the parity metrics recorded at the end of this file all pass.
--
-- Identifiers are derived deterministically from the legacy ones — `acc_x` becomes `usr_x`, `wsp_x`
-- becomes `tnt_x` — so the mapping is reproducible, re-runnable reasoning is possible, and a human
-- reading two identifiers side by side can see they are the same record. Where prefixes cannot be
-- preserved the relationship is recorded in `identity_plane_provenance` instead.
--
-- The governing rule throughout is that effective authority must not change. Where a faithful copy
-- and a tidy copy disagree, this migration takes the faithful one and leaves a comment saying so.

-- ---------------------------------------------------------------------------
-- 1. Accounts become management Users
-- ---------------------------------------------------------------------------

INSERT INTO users (id, display_name, status, revision, security_revision, created_at, updated_at, disabled_at)
SELECT
    'usr_' || substring(account.id FROM 5),
    account.display_name,
    -- Legacy `claim_required` Accounts were invitees who never set a credential. There is no such
    -- management status now, and there does not need to be: such a User has no active credential
    -- row, so it cannot authenticate either way. Mapping it to `disabled` would be a *narrowing*
    -- that blocks the recovery flow it is waiting for, so it maps to `active`.
    CASE account.status WHEN 'disabled' THEN 'disabled' ELSE 'active' END,
    account.revision,
    account.security_revision,
    account.created_at,
    account.updated_at,
    CASE WHEN account.status = 'disabled' THEN account.disabled_at END
FROM accounts account;

INSERT INTO user_identifiers (id, user_id, kind, value, normalized_value, is_primary, verified_at, created_at, updated_at, disabled_at)
SELECT
    'uid_' || substring(identifier.id FROM 5),
    'usr_' || substring(identifier.account_id FROM 5),
    identifier.kind,
    identifier.value,
    identifier.normalized_value,
    identifier.is_primary,
    identifier.verified_at,
    identifier.created_at,
    identifier.updated_at,
    identifier.disabled_at
FROM account_identifiers identifier;

INSERT INTO user_credentials (id, user_id, password_hash, status, rotation_required, revision, created_at, updated_at, expires_at, revoked_at, last_used_at)
SELECT
    'ucr_' || substring(credential.id FROM 5),
    'usr_' || substring(credential.account_id FROM 5),
    -- The hash is copied verbatim. Management credentials keep the same pepper across this change,
    -- so every existing password continues to work; a re-peppering would silently lock everyone
    -- out and is not something a migration can do without the plaintext.
    credential.password_hash,
    credential.status,
    FALSE,
    credential.revision,
    credential.created_at,
    credential.updated_at,
    credential.expires_at,
    credential.revoked_at,
    credential.last_used_at
FROM account_password_credentials credential;

-- Existing throttle rows retain their lifecycle evidence. Their keyed fingerprints were produced
-- by the legacy digest domain and therefore cannot collide with or throttle a bucket produced by
-- the new management mechanics; live buckets naturally repopulate after cutover.
--
-- The legacy schema allowed a zero-count row even though normal writes start at one. Preserve that
-- valid historical state rather than inventing an attempt during migration.
ALTER TABLE user_auth_attempts DROP CONSTRAINT user_auth_attempts_attempts_check;
ALTER TABLE user_auth_attempts
    ADD CONSTRAINT user_auth_attempts_attempts_check CHECK (attempts >= 0);

ALTER TABLE user_signup_attempts DROP CONSTRAINT user_signup_attempts_attempts_check;
ALTER TABLE user_signup_attempts
    ADD CONSTRAINT user_signup_attempts_attempts_check CHECK (attempts >= 0);

INSERT INTO user_auth_attempts (
    login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
)
SELECT login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
FROM account_auth_attempts;

INSERT INTO user_signup_attempts (
    login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
)
SELECT login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
FROM account_signup_attempts;

-- Sessions are preserved as lifecycle evidence.
--
-- Legacy handles remain unusable because the new resolver computes a plane- and purpose-separated
-- verifier, and legacy sessions have no CSRF token. Active rows stay active as historical state
-- rather than being rewritten as a logout that never occurred; clients re-authenticate at cutover.
--
-- The required CSRF verifier is filled with a deterministic migration-only digest. Nothing issued
-- to a client can produce it under the new keyed digest algorithm.
INSERT INTO user_sessions (
    id, user_id, handle_verifier, csrf_verifier, authentication_method,
    revision, security_revision, authorization_revision, selected_tenant_id,
    authenticated_at, last_activity_at, expires_at, revoked_at, revocation_reason
)
SELECT
    'uss_' || substring(session.id FROM 5),
    'usr_' || substring(session.account_id FROM 5),
    session.handle_verifier,
    decode(md5('migrated-csrf:' || session.id) || md5('migrated-csrf-2:' || session.id), 'hex'),
    'password',
    session.revision,
    session.security_revision,
    session.authorization_revision,
    NULL,
    session.authenticated_at,
    session.last_activity_at,
    session.expires_at,
    session.revoked_at,
    CASE
        WHEN session.revoked_at IS NULL THEN NULL
        WHEN session.revocation_reason IN (
            'logout', 'credential_change', 'lifecycle_change', 'administrative'
        ) THEN session.revocation_reason
        ELSE 'administrative'
    END
FROM account_sessions session;

-- ---------------------------------------------------------------------------
-- 2. Workspaces become Tenants
-- ---------------------------------------------------------------------------

INSERT INTO tenants (id, name, slug, status, revision, created_at, updated_at, disabled_at)
SELECT
    'tnt_' || substring(workspace.id FROM 5),
    workspace.name,
    -- Legacy Workspaces have no slug. Deriving one from the name would risk collisions and expose
    -- a customer name in a URL that never contained one; deriving it from the identifier suffix is
    -- unique by construction. Underscores become hyphens to satisfy the slug pattern, which is what
    -- turns `wsp_legacy_platform` into `legacy-platform`.
    regexp_replace(lower(substring(workspace.id FROM 5)), '[^a-z0-9-]', '-', 'g'),
    workspace.status,
    1,
    workspace.created_at,
    workspace.updated_at,
    CASE WHEN workspace.status = 'disabled' THEN workspace.updated_at END
FROM customer_workspaces workspace;

-- A Workspace User becomes a Tenant membership — not a second identity.
--
-- This is the central simplification of the change: the credential, identifier, and session that
-- used to hang off the Account now hang off one global User, and this row carries only
-- participation and its lifecycle.
INSERT INTO tenant_user_mappings (
    id, tenant_id, user_id, display_name, membership_role, status,
    revision, authorization_revision, created_at, updated_at, revoked_at
)
SELECT
    'tum_' || substring(workspace_user.id FROM 6),
    'tnt_' || substring(workspace_user.workspace_id FROM 5),
    'usr_' || substring(workspace_user.account_id FROM 5),
    workspace_user.display_name,
    workspace_user.membership_role,
    CASE workspace_user.status WHEN 'disabled' THEN 'revoked' ELSE 'active' END,
    workspace_user.revision,
    workspace_user.authorization_revision,
    workspace_user.created_at,
    workspace_user.updated_at,
    CASE WHEN workspace_user.status = 'disabled' THEN workspace_user.disabled_at END
FROM workspace_users workspace_user;

-- Restore selected-Tenant context only after the referenced Tenant mappings exist.
UPDATE user_sessions migrated
SET selected_tenant_id = 'tnt_' || substring(legacy.selected_workspace_id FROM 5)
FROM account_sessions legacy
JOIN workspace_users workspace_user
  ON workspace_user.workspace_id = legacy.selected_workspace_id
 AND workspace_user.id = legacy.selected_workspace_user_id
 AND workspace_user.account_id = legacy.account_id
WHERE migrated.id = 'uss_' || substring(legacy.id FROM 5);

-- Pending and consumed signup rows retain their exact lifecycle. Existing verifier bytes are
-- intentionally inert under the new digest domain; a resend replaces the verifier on this row.
INSERT INTO pending_user_signups (
    id, normalized_email, email, display_name, tenant_name, password_hash,
    token_verifier, created_at, updated_at, expires_at, consumed_at
)
SELECT
    'pus_' || substring(signup.id FROM 5),
    signup.normalized_email,
    signup.normalized_email,
    signup.display_name,
    signup.workspace_name,
    signup.password_hash,
    signup.verification_verifier,
    signup.created_at,
    signup.updated_at,
    signup.expires_at,
    signup.consumed_at
FROM pending_account_signups signup;

-- Invitations become Tenant invitations. The legacy schema allowed duplicate pending invitations
-- for one address and Workspace while the Tenant model permits one current token. Preserve every
-- row, but close all except the newest duplicate. A required lifecycle parity metric below detects
-- this condition and blocks cutover until an operator has reviewed it.
WITH ranked AS (
    SELECT
        invitation.*,
        row_number() OVER (
            PARTITION BY invitation.workspace_id, invitation.normalized_email, invitation.status
            ORDER BY invitation.updated_at DESC, invitation.id DESC
        ) AS pending_rank
    FROM workspace_membership_invitations invitation
)
INSERT INTO tenant_invitations (
    id, tenant_id, normalized_email, email, intended_membership_role,
    token_verifier, status, created_by_user_id, created_at, expires_at,
    activated_at, revoked_at
)
SELECT
    'tin_' || substring(invitation.id FROM 6),
    'tnt_' || substring(invitation.workspace_id FROM 5),
    invitation.normalized_email,
    invitation.normalized_email,
    invitation.intended_membership_role,
    COALESCE(
        invitation.activation_verifier,
        decode(md5('migrated-invitation:' || invitation.id) || md5('migrated-invitation-2:' || invitation.id), 'hex')
    ),
    CASE
        WHEN invitation.status = 'pending' AND invitation.pending_rank > 1 THEN 'revoked'
        ELSE invitation.status
    END,
    'usr_' || substring(invitation.created_by_account_id FROM 5),
    invitation.created_at,
    invitation.expires_at,
    invitation.activated_at,
    CASE
        WHEN invitation.status = 'pending' AND invitation.pending_rank > 1 THEN NOW()
        ELSE invitation.revoked_at
    END
FROM ranked invitation;

-- ---------------------------------------------------------------------------
-- 3. Realm ownership
-- ---------------------------------------------------------------------------

-- Every existing Realm belongs to the Tenant its Workspace became. A standalone deployment has no
-- Workspaces and therefore produces no rows here, which is exactly the ownerless initialization the
-- standalone mode requires.
INSERT INTO tenant_realm_mappings (id, tenant_id, realm_id, created_by_user_id, created_at)
SELECT
    'trm_' || md5(realm.workspace_id || ':' || realm.id),
    'tnt_' || substring(realm.workspace_id FROM 5),
    realm.id,
    CASE
        WHEN realm.created_by_account_id IS NOT NULL
        THEN 'usr_' || substring(realm.created_by_account_id FROM 5)
    END,
    realm.created_at
FROM realms realm
WHERE EXISTS (SELECT 1 FROM customer_workspaces w WHERE w.id = realm.workspace_id);

-- ---------------------------------------------------------------------------
-- 4. Management Groups
-- ---------------------------------------------------------------------------

-- Workspace Groups keep their identifier: both the old and new tables use the `grp_` prefix, so the
-- same Group is literally the same row identifier before and after.
INSERT INTO groups (
    id, tenant_id, name, slug, description, status, revision,
    created_by_user_id, created_at, updated_at, disabled_at
)
SELECT
    workspace_group.id,
    'tnt_' || substring(workspace_group.workspace_id FROM 5),
    workspace_group.name,
    workspace_group.slug,
    workspace_group.description,
    workspace_group.status,
    workspace_group.revision,
    'usr_' || substring(workspace_group.created_by_account_id FROM 5),
    workspace_group.created_at,
    workspace_group.updated_at,
    workspace_group.disabled_at
FROM workspace_groups workspace_group;

INSERT INTO group_user_mappings (id, tenant_id, group_id, user_id, created_by_user_id, created_at)
SELECT
    'gum_' || substring(member.id FROM 5),
    'tnt_' || substring(member.workspace_id FROM 5),
    member.group_id,
    'usr_' || substring(workspace_user.account_id FROM 5),
    'usr_' || substring(member.created_by_account_id FROM 5),
    member.created_at
FROM workspace_group_members member
JOIN workspace_users workspace_user ON workspace_user.id = member.workspace_user_id;

-- ---------------------------------------------------------------------------
-- 5. Resource sets
-- ---------------------------------------------------------------------------

INSERT INTO resource_sets (id, tenant_id, name, description, built_in, revision, created_at, updated_at)
SELECT
    'rst_' || substring(resource_set.id FROM 5),
    'tnt_' || substring(resource_set.workspace_id FROM 5),
    resource_set.name,
    resource_set.description,
    resource_set.built_in,
    resource_set.revision,
    resource_set.created_at,
    resource_set.updated_at
FROM workspace_resource_sets resource_set;

INSERT INTO resource_set_resource_mappings (
    id, resource_set_id, tenant_id, resource_kind, selector, realm_id, client_id, group_id, created_at
)
SELECT
    'rsm_' || substring(binding.id FROM 5),
    'rst_' || substring(binding.resource_set_id FROM 5),
    'tnt_' || substring(binding.workspace_id FROM 5),
    -- The Workspace resource kind is the Tenant resource kind under the new vocabulary.
    CASE binding.target_type WHEN 'workspace' THEN 'tenant' ELSE binding.target_type END,
    CASE binding.selector WHEN 'all' THEN 'all_of_kind' ELSE binding.selector END,
    binding.realm_id,
    binding.client_id,
    binding.group_id,
    binding.created_at
FROM workspace_resource_set_bindings binding;

-- ---------------------------------------------------------------------------
-- 6. Roles
-- ---------------------------------------------------------------------------

-- Legacy roles are copied with their *exact* permission sets rather than mapped onto the new
-- built-in roles by name.
--
-- This is the most consequential decision in the migration and it is deliberate. The names line up
-- temptingly — `workspace_owner` looks like `tenant_owner`, `realm_administrator` looks like
-- `realm_administrator` — but the permission sets do not: the deployed built-ins hold 40 and 14
-- permissions where the new ones hold 42 and 18. Mapping by name would hand every migrated
-- administrator authority they were never granted, which is precisely what "backfill without
-- widening permissions" forbids. The new built-in roles stand for new grants; migrated grants keep
-- what they had.
--
-- Two destinations, because authority sits at two levels:
--
--   * platform-scoped assignments become a deployment-level built-in role, since platform authority
--     is not Tenant-owned and a Tenant-owned role may not carry it;
--   * everything else becomes a Tenant-owned role in the Tenant where it was actually used.

-- 6a. Deployment-level roles for platform-scoped assignments.
INSERT INTO roles (id, code, name, version, permits_platform_scope, built_in, tenant_id, created_at, updated_at)
SELECT DISTINCT
    'rol_' || md5('platform:' || legacy_role.id),
    legacy_role.code || '_migrated',
    legacy_role.name || ' (migrated)',
    legacy_role.version,
    TRUE,
    TRUE,
    NULL,
    NOW(),
    NOW()
FROM management_roles legacy_role
JOIN workspace_user_role_assignments assignment ON assignment.role_id = legacy_role.id
WHERE assignment.platform_scoped AND assignment.revoked_at IS NULL;

-- 6b. Tenant-owned roles, one per (Tenant, legacy role) pair that is actually used.
--
-- `md5(tenant || role)` keeps the identifier inside the 48-character bound that a wider
-- concatenation of two UUID suffixes would breach.
INSERT INTO roles (id, code, name, version, permits_platform_scope, built_in, tenant_id, created_at, updated_at)
SELECT DISTINCT
    'rol_' || md5(used.tenant_id || ':' || used.role_id),
    -- A legacy custom role keeps its code. A legacy built-in becomes `<code>_migrated`, so it is
    -- distinguishable from the new built-in of the same name that means something slightly wider.
    -- If a customer already defined a custom role with that exact code the unique index raises and
    -- this migration fails loudly, which is the correct outcome: silently merging two roles would
    -- change authority.
    CASE WHEN legacy_role.built_in THEN legacy_role.code || '_migrated' ELSE legacy_role.code END,
    CASE WHEN legacy_role.built_in THEN legacy_role.name || ' (migrated)' ELSE legacy_role.name END,
    legacy_role.version,
    FALSE,
    FALSE,
    used.tenant_id,
    NOW(),
    NOW()
FROM (
    SELECT DISTINCT
        'tnt_' || substring(assignment.workspace_id FROM 5) AS tenant_id,
        assignment.role_id
    FROM workspace_user_role_assignments assignment
    WHERE NOT assignment.platform_scoped AND assignment.revoked_at IS NULL
    UNION
    SELECT DISTINCT
        'tnt_' || substring(assignment.workspace_id FROM 5) AS tenant_id,
        assignment.role_id
    FROM workspace_group_role_assignments assignment
    WHERE assignment.revoked_at IS NULL
) AS used
JOIN management_roles legacy_role ON legacy_role.id = used.role_id;

-- Their permissions are copied verbatim in step 7, once provenance exists to resolve each new role
-- back to the legacy role it came from.

-- ---------------------------------------------------------------------------
-- 7. Provenance
-- ---------------------------------------------------------------------------

-- Recorded before the role permissions are copied, because that copy resolves legacy roles through
-- provenance rather than repeating the identifier derivations.
INSERT INTO identity_plane_provenance (legacy_kind, legacy_id, new_plane, new_kind, new_id)
SELECT 'account', id, 'management', 'user', 'usr_' || substring(id FROM 5) FROM accounts
UNION ALL
SELECT 'workspace', id, 'management', 'tenant', 'tnt_' || substring(id FROM 5) FROM customer_workspaces
UNION ALL
SELECT 'workspace_user', id, 'management', 'tenant_user_mapping', 'tum_' || substring(id FROM 6) FROM workspace_users
UNION ALL
SELECT 'workspace_group', id, 'management', 'group', id FROM workspace_groups
UNION ALL
SELECT 'workspace_group_member', id, 'management', 'group_user_mapping', 'gum_' || substring(id FROM 5)
FROM workspace_group_members
UNION ALL
SELECT 'account_session', id, 'management', 'user_session', 'uss_' || substring(id FROM 5) FROM account_sessions
UNION ALL
SELECT 'workspace_resource_set', id, 'management', 'resource_set', 'rst_' || substring(id FROM 5)
FROM workspace_resource_sets;

-- Role provenance is one row per created role. A legacy role used in three Tenants produced three
-- Tenant-owned roles, so the legacy side is qualified by Tenant to keep the mapping one-to-one.
INSERT INTO identity_plane_provenance (legacy_kind, legacy_id, new_plane, new_kind, new_id)
SELECT DISTINCT
    'management_role',
    'platform:' || legacy_role.id,
    'management',
    'role',
    'rol_' || md5('platform:' || legacy_role.id)
FROM management_roles legacy_role
JOIN workspace_user_role_assignments assignment ON assignment.role_id = legacy_role.id
WHERE assignment.platform_scoped AND assignment.revoked_at IS NULL;

INSERT INTO identity_plane_provenance (legacy_kind, legacy_id, new_plane, new_kind, new_id)
SELECT DISTINCT
    'management_role',
    used.tenant_id || ':' || used.role_id,
    'management',
    'role',
    'rol_' || md5(used.tenant_id || ':' || used.role_id)
FROM (
    SELECT DISTINCT
        'tnt_' || substring(assignment.workspace_id FROM 5) AS tenant_id,
        assignment.role_id
    FROM workspace_user_role_assignments assignment
    WHERE NOT assignment.platform_scoped AND assignment.revoked_at IS NULL
    UNION
    SELECT DISTINCT
        'tnt_' || substring(assignment.workspace_id FROM 5) AS tenant_id,
        assignment.role_id
    FROM workspace_group_role_assignments assignment
    WHERE assignment.revoked_at IS NULL
) AS used;

-- Now the permissions, resolved through provenance. The legacy role identifier is the part of the
-- provenance key after the qualifier.
INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT DISTINCT
    'rpm_' || md5(provenance.new_id || ':' || legacy_permission.permission_code),
    provenance.new_id,
    legacy_permission.permission_code
FROM identity_plane_provenance provenance
JOIN management_role_permissions legacy_permission
    ON legacy_permission.role_id = split_part(provenance.legacy_id, ':', 2)
WHERE provenance.legacy_kind = 'management_role';

-- ---------------------------------------------------------------------------
-- 8. Role assignments become role mappings
-- ---------------------------------------------------------------------------

INSERT INTO user_role_mappings (
    id, user_id, role_id, platform_scoped, tenant_id, resource_set_id, realm_id,
    revision, created_by_user_id, created_at, revoked_at
)
SELECT
    'urm_' || substring(assignment.id FROM 5),
    'usr_' || substring(workspace_user.account_id FROM 5),
    'rol_' || md5(
        CASE
            WHEN assignment.platform_scoped THEN 'platform:' || assignment.role_id
            ELSE 'tnt_' || substring(assignment.workspace_id FROM 5) || ':' || assignment.role_id
        END
    ),
    assignment.platform_scoped,
    CASE WHEN NOT assignment.platform_scoped THEN 'tnt_' || substring(assignment.workspace_id FROM 5) END,
    CASE WHEN NOT assignment.platform_scoped THEN 'rst_' || substring(assignment.resource_set_id FROM 5) END,
    NULL,
    assignment.revision,
    CASE
        WHEN assignment.created_by_account_id IS NOT NULL
        THEN 'usr_' || substring(assignment.created_by_account_id FROM 5)
    END,
    assignment.created_at,
    assignment.revoked_at
FROM workspace_user_role_assignments assignment
JOIN workspace_users workspace_user ON workspace_user.id = assignment.workspace_user_id
-- Revoked assignments confer nothing and their roles were never created above, so copying them
-- would reference a role that does not exist. Their history stays in the legacy table and in audit.
WHERE assignment.revoked_at IS NULL
  AND (assignment.platform_scoped OR assignment.resource_set_id IS NOT NULL);

INSERT INTO group_role_mappings (
    id, tenant_id, group_id, role_id, resource_set_id, revision, created_by_user_id, created_at, revoked_at
)
SELECT
    'grm_' || substring(assignment.id FROM 5),
    'tnt_' || substring(assignment.workspace_id FROM 5),
    assignment.group_id,
    'rol_' || md5('tnt_' || substring(assignment.workspace_id FROM 5) || ':' || assignment.role_id),
    'rst_' || substring(assignment.resource_set_id FROM 5),
    assignment.revision,
    CASE
        WHEN assignment.created_by_account_id IS NOT NULL
        THEN 'usr_' || substring(assignment.created_by_account_id FROM 5)
    END,
    assignment.created_at,
    assignment.revoked_at
FROM workspace_group_role_assignments assignment
WHERE assignment.revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- 8b. Direct management grants become synthetic roles and role mappings
-- ---------------------------------------------------------------------------

-- Legacy `workspace_user_management_grants` carry an arbitrary permission set per grant rather
-- than naming a reusable role. Each distinct (Tenant, permission set) becomes one synthetic
-- Tenant-owned role, so that a User with two grants that happen to share the same permissions
-- reuses one role rather than producing duplicates.
--
-- Resource sets are reused from the role-assignment backfill where the target already has one;
-- otherwise a new set is created here.

-- 8b-i. Create one synthetic role per distinct (Tenant, permission-set hash).
--
-- The permission set is encoded as its md5 of alphabetically sorted codes, which is reproducible
-- and safe in a deterministic identifier.
WITH grant_permission_sets AS (
    SELECT
        'tnt_' || substring(grant_row.workspace_id FROM 5) AS tenant_id,
        grant_row.id AS grant_id,
        md5(string_agg(perm.permission_code, ',' ORDER BY perm.permission_code)) AS perm_hash
    FROM workspace_user_management_grants grant_row
    JOIN workspace_user_management_grant_permissions perm ON perm.grant_id = grant_row.id
    WHERE grant_row.revoked_at IS NULL
    GROUP BY grant_row.workspace_id, grant_row.id
),
distinct_sets AS (
    SELECT DISTINCT tenant_id, perm_hash FROM grant_permission_sets
)
INSERT INTO roles (id, code, name, version, permits_platform_scope, built_in, tenant_id, created_at, updated_at)
SELECT
    'rol_' || md5('grant:' || ds.tenant_id || ':' || ds.perm_hash),
    'grant_' || substring(ds.perm_hash FROM 1 FOR 12),
    'Migrated grant (' || substring(ds.perm_hash FROM 1 FOR 8) || ')',
    1,
    FALSE,
    FALSE,
    ds.tenant_id,
    NOW(),
    NOW()
FROM distinct_sets ds
ON CONFLICT (id) DO NOTHING;

-- 8b-ii. Populate the synthetic roles' permissions.
WITH grant_permission_sets AS (
    SELECT
        'tnt_' || substring(grant_row.workspace_id FROM 5) AS tenant_id,
        grant_row.id AS grant_id,
        md5(string_agg(perm.permission_code, ',' ORDER BY perm.permission_code)) AS perm_hash
    FROM workspace_user_management_grants grant_row
    JOIN workspace_user_management_grant_permissions perm ON perm.grant_id = grant_row.id
    WHERE grant_row.revoked_at IS NULL
    GROUP BY grant_row.workspace_id, grant_row.id
),
distinct_sets AS (
    SELECT DISTINCT tenant_id, perm_hash FROM grant_permission_sets
),
expanded AS (
    SELECT DISTINCT
        ds.tenant_id,
        ds.perm_hash,
        perm.permission_code
    FROM distinct_sets ds
    JOIN grant_permission_sets gps ON gps.tenant_id = ds.tenant_id AND gps.perm_hash = ds.perm_hash
    JOIN workspace_user_management_grant_permissions perm ON perm.grant_id = gps.grant_id
)
INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT DISTINCT
    'rpm_' || md5('grant:' || ex.tenant_id || ':' || ex.perm_hash || ':' || ex.permission_code),
    'rol_' || md5('grant:' || ex.tenant_id || ':' || ex.perm_hash),
    ex.permission_code
FROM expanded ex
ON CONFLICT (id) DO NOTHING;

-- 8b-iii. Ensure a resource set exists for each grant target.
--
-- Workspace-wide targets use the built-in "Entire workspace" set that the resource-set migration
-- already created. Realm and Client targets may or may not already have a set from the
-- role-assignment backfill. Where one is missing, create it.

-- Realm-targeted grants that have no existing resource set.
INSERT INTO resource_sets (id, tenant_id, name, description, built_in, revision, created_at, updated_at)
SELECT DISTINCT
    'rst_' || md5('grant-realm:' || grant_row.workspace_id || ':' || grant_row.realm_id),
    'tnt_' || substring(grant_row.workspace_id FROM 5),
    'Realm ' || grant_row.realm_id || ' (grant)',
    'Generated during the identity-plane backfill from a direct management grant.',
    FALSE, 1, NOW(), NOW()
FROM workspace_user_management_grants grant_row
WHERE grant_row.revoked_at IS NULL
  AND grant_row.target_type = 'realm'
  AND NOT EXISTS (
      SELECT 1 FROM resource_sets rs
      WHERE rs.tenant_id = 'tnt_' || substring(grant_row.workspace_id FROM 5)
        AND rs.id = 'rst_' || substring(
            (SELECT s.id FROM workspace_resource_sets s
             WHERE s.workspace_id = grant_row.workspace_id
               AND s.name = 'Realm ' || grant_row.realm_id
             LIMIT 1) FROM 5)
  )
  AND NOT EXISTS (
      SELECT 1 FROM resource_sets rs
      WHERE rs.id = 'rst_' || md5('grant-realm:' || grant_row.workspace_id || ':' || grant_row.realm_id)
  )
ON CONFLICT (id) DO NOTHING;

INSERT INTO resource_set_resource_mappings (id, resource_set_id, tenant_id, resource_kind, selector, realm_id, created_at)
SELECT DISTINCT
    'rsm_' || md5('grant-realm:' || grant_row.workspace_id || ':' || grant_row.realm_id),
    'rst_' || md5('grant-realm:' || grant_row.workspace_id || ':' || grant_row.realm_id),
    'tnt_' || substring(grant_row.workspace_id FROM 5),
    'realm', 'exact', grant_row.realm_id, NOW()
FROM workspace_user_management_grants grant_row
WHERE grant_row.revoked_at IS NULL
  AND grant_row.target_type = 'realm'
  AND EXISTS (
      SELECT 1 FROM resource_sets rs
      WHERE rs.id = 'rst_' || md5('grant-realm:' || grant_row.workspace_id || ':' || grant_row.realm_id)
  )
ON CONFLICT (id) DO NOTHING;

-- Client-targeted grants.
INSERT INTO resource_sets (id, tenant_id, name, description, built_in, revision, created_at, updated_at)
SELECT DISTINCT
    'rst_' || md5('grant-client:' || grant_row.workspace_id || ':' || grant_row.realm_id || ':' || grant_row.client_id),
    'tnt_' || substring(grant_row.workspace_id FROM 5),
    'Client ' || grant_row.client_id || ' (grant)',
    'Generated during the identity-plane backfill from a direct management grant.',
    FALSE, 1, NOW(), NOW()
FROM workspace_user_management_grants grant_row
WHERE grant_row.revoked_at IS NULL
  AND grant_row.target_type = 'client'
  AND NOT EXISTS (
      SELECT 1 FROM resource_sets rs
      WHERE rs.id = 'rst_' || md5('grant-client:' || grant_row.workspace_id || ':' || grant_row.realm_id || ':' || grant_row.client_id)
  )
ON CONFLICT (id) DO NOTHING;

INSERT INTO resource_set_resource_mappings (id, resource_set_id, tenant_id, resource_kind, selector, realm_id, client_id, created_at)
SELECT DISTINCT
    'rsm_' || md5('grant-client:' || grant_row.workspace_id || ':' || grant_row.realm_id || ':' || grant_row.client_id),
    'rst_' || md5('grant-client:' || grant_row.workspace_id || ':' || grant_row.realm_id || ':' || grant_row.client_id),
    'tnt_' || substring(grant_row.workspace_id FROM 5),
    'client', 'exact', grant_row.realm_id, grant_row.client_id, NOW()
FROM workspace_user_management_grants grant_row
WHERE grant_row.revoked_at IS NULL
  AND grant_row.target_type = 'client'
  AND EXISTS (
      SELECT 1 FROM resource_sets rs
      WHERE rs.id = 'rst_' || md5('grant-client:' || grant_row.workspace_id || ':' || grant_row.realm_id || ':' || grant_row.client_id)
  )
ON CONFLICT (id) DO NOTHING;

-- Tenant Realm mapping must exist for the resource set FK. Insert if the role-assignment backfill
-- or step 3 did not already create one.
INSERT INTO tenant_realm_mappings (id, tenant_id, realm_id, created_at)
SELECT DISTINCT
    'trm_' || md5('grant:' || grant_row.workspace_id || ':' || grant_row.realm_id),
    'tnt_' || substring(grant_row.workspace_id FROM 5),
    grant_row.realm_id,
    grant_row.created_at
FROM workspace_user_management_grants grant_row
WHERE grant_row.revoked_at IS NULL
  AND grant_row.realm_id IS NOT NULL
  AND NOT EXISTS (
      SELECT 1 FROM tenant_realm_mappings trm WHERE trm.realm_id = grant_row.realm_id
  )
ON CONFLICT (id) DO NOTHING;

-- 8b-iv. Create user_role_mappings with expires_at from each active grant.
WITH grant_permission_sets AS (
    SELECT
        'tnt_' || substring(grant_row.workspace_id FROM 5) AS tenant_id,
        grant_row.id AS grant_id,
        md5(string_agg(perm.permission_code, ',' ORDER BY perm.permission_code)) AS perm_hash
    FROM workspace_user_management_grants grant_row
    JOIN workspace_user_management_grant_permissions perm ON perm.grant_id = grant_row.id
    WHERE grant_row.revoked_at IS NULL
    GROUP BY grant_row.workspace_id, grant_row.id
)
INSERT INTO user_role_mappings (
    id, user_id, role_id, platform_scoped, tenant_id, resource_set_id, realm_id,
    revision, created_by_user_id, created_at, expires_at, revoked_at
)
SELECT
    'urm_' || md5('grant:' || grant_row.id),
    'usr_' || substring(workspace_user.account_id FROM 5),
    'rol_' || md5('grant:' || gps.tenant_id || ':' || gps.perm_hash),
    FALSE,
    gps.tenant_id,
    CASE grant_row.target_type
        WHEN 'workspace' THEN (
            SELECT rs.id FROM resource_sets rs
            WHERE rs.tenant_id = gps.tenant_id AND rs.built_in LIMIT 1
        )
        WHEN 'realm' THEN COALESCE(
            'rst_' || substring((
                SELECT s.id FROM workspace_resource_sets s
                WHERE s.workspace_id = grant_row.workspace_id
                  AND s.name = 'Realm ' || grant_row.realm_id LIMIT 1
            ) FROM 5),
            'rst_' || md5('grant-realm:' || grant_row.workspace_id || ':' || grant_row.realm_id)
        )
        WHEN 'client' THEN COALESCE(
            'rst_' || substring((
                SELECT s.id FROM workspace_resource_sets s
                WHERE s.workspace_id = grant_row.workspace_id
                  AND s.name = 'Client ' || grant_row.client_id LIMIT 1
            ) FROM 5),
            'rst_' || md5('grant-client:' || grant_row.workspace_id || ':' || grant_row.realm_id || ':' || grant_row.client_id)
        )
    END,
    NULL,
    grant_row.revision,
    'usr_' || substring(grant_row.created_by_account_id FROM 5),
    grant_row.created_at,
    grant_row.expires_at,
    NULL
FROM workspace_user_management_grants grant_row
JOIN grant_permission_sets gps ON gps.grant_id = grant_row.id
JOIN workspace_users workspace_user ON workspace_user.id = grant_row.workspace_user_id
WHERE grant_row.revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- 9. Realm subjects become Realm Users
-- ---------------------------------------------------------------------------

-- A Realm subject was a credential-free pointer at a Workspace User: the management identity was
-- doing double duty as the application identity. Each becomes a real Realm User — but one that
-- cannot authenticate.
--
-- `claim_required` is the honest state. These identities never had a Realm-local credential, and
-- there is none to copy: the management password belongs to a management User in the other plane
-- and must not become an application credential. Any credential presented against such a User
-- fails exactly as an invalid one does, until a verified recovery establishes a real one.
INSERT INTO realm_users (id, realm_id, display_name, status, revision, security_revision, created_at, updated_at, disabled_at)
SELECT
    'rusr_' || md5(subject.subject_id),
    subject.realm_id,
    workspace_user.display_name,
    CASE subject.status WHEN 'disabled' THEN 'disabled' ELSE 'claim_required' END,
    subject.revision,
    1,
    subject.created_at,
    subject.updated_at,
    CASE WHEN subject.status = 'disabled' THEN subject.disabled_at END
FROM realm_user_subjects subject
JOIN workspace_users workspace_user ON workspace_user.id = subject.workspace_user_id;

-- The subject's identifier is carried over unverified, so recovery has something to send to and
-- the directory is searchable — but `verified_at` stays NULL, because control of the address was
-- proven against a management identity, not this one.
INSERT INTO realm_user_identifiers (
    id, realm_id, realm_user_id, kind, value, normalized_value, is_primary, verified_at, created_at, updated_at
)
SELECT DISTINCT ON (subject.realm_id, identifier.normalized_value)
    'ruid_' || md5(subject.subject_id || ':' || identifier.id),
    subject.realm_id,
    'rusr_' || md5(subject.subject_id),
    'email',
    identifier.value,
    identifier.normalized_value,
    TRUE,
    NULL,
    subject.created_at,
    subject.updated_at
FROM realm_user_subjects subject
JOIN workspace_users workspace_user ON workspace_user.id = subject.workspace_user_id
JOIN account_identifiers identifier
    ON identifier.account_id = workspace_user.account_id
   AND identifier.is_primary
   AND identifier.disabled_at IS NULL
-- Realm-local uniqueness is per (Realm, address). Two Workspace Users sharing a primary address in
-- one Realm would collide, so the first by subject wins and the rest are left identifier-less for
-- an administrator to resolve. Deterministic ordering keeps the choice reproducible.
ORDER BY subject.realm_id, identifier.normalized_value, subject.subject_id;

INSERT INTO identity_plane_provenance (legacy_kind, legacy_id, new_plane, new_kind, new_id)
SELECT 'realm_user_subject', subject_id, 'application', 'realm_user', 'rusr_' || md5(subject_id)
FROM realm_user_subjects subject
WHERE EXISTS (SELECT 1 FROM workspace_users wu WHERE wu.id = subject.workspace_user_id);

-- ---------------------------------------------------------------------------
-- 10. Application Groups and Client access
-- ---------------------------------------------------------------------------

-- A Workspace Group that held Client access becomes a Realm Group in each Realm where it held it.
--
-- The legacy Group did two jobs at once: it conferred management authority and it conferred
-- application access. Those split here — the management half stayed in `groups` at step 4, and this
-- is the application half. A Group used in two Realms becomes two Realm Groups, because a Realm
-- Group belongs to exactly one Realm and its members are that Realm's Users.
INSERT INTO realm_groups (
    id, realm_id, name, slug, description, status, revision, created_by_user_id, created_at, updated_at, disabled_at
)
SELECT DISTINCT
    'rgrp_' || md5(assignment.realm_id || ':' || assignment.group_id),
    assignment.realm_id,
    workspace_group.name,
    workspace_group.slug,
    workspace_group.description,
    workspace_group.status,
    workspace_group.revision,
    'usr_' || substring(workspace_group.created_by_account_id FROM 5),
    workspace_group.created_at,
    workspace_group.updated_at,
    workspace_group.disabled_at
FROM client_group_assignments assignment
JOIN workspace_groups workspace_group ON workspace_group.id = assignment.group_id
WHERE assignment.revoked_at IS NULL;

-- Membership follows: a member of the legacy Group who has a Realm subject in that Realm becomes a
-- member of the Realm Group. A member with no subject in the Realm had no application access
-- through it either, so none is created — that is the "without widening" rule applied to access.
INSERT INTO realm_group_user_mappings (id, realm_id, realm_group_id, realm_user_id, created_by_user_id, created_at)
SELECT DISTINCT
    'rgum_' || md5(realm_group.id || ':' || subject.subject_id),
    realm_group.realm_id,
    realm_group.id,
    'rusr_' || md5(subject.subject_id),
    member.created_by_account_id_new,
    member.created_at
FROM (
    SELECT
        m.group_id,
        m.workspace_user_id,
        m.created_at,
        'usr_' || substring(m.created_by_account_id FROM 5) AS created_by_account_id_new
    FROM workspace_group_members m
) AS member
JOIN realm_groups realm_group
    ON realm_group.id IN (
        SELECT 'rgrp_' || md5(a.realm_id || ':' || a.group_id)
        FROM client_group_assignments a
        WHERE a.group_id = member.group_id AND a.revoked_at IS NULL
    )
JOIN realm_user_subjects subject
    ON subject.workspace_user_id = member.workspace_user_id
   AND subject.realm_id = realm_group.realm_id
JOIN realm_users realm_user ON realm_user.id = 'rusr_' || md5(subject.subject_id);

-- Direct Client access. The Workspace User and Realm subject columns collapse into a single Realm
-- User reference: there is no longer a management identity in the access path at all.
INSERT INTO client_user_mappings (
    id, realm_id, client_id, realm_user_id, status, revision, metadata,
    created_by_user_id, created_at, updated_at, revoked_at
)
SELECT
    'cum_' || substring(assignment.id FROM 5),
    assignment.realm_id,
    assignment.client_id,
    'rusr_' || md5(assignment.realm_subject_id),
    assignment.status,
    assignment.revision,
    assignment.metadata,
    'usr_' || substring(assignment.created_by_account_id FROM 5),
    assignment.created_at,
    assignment.updated_at,
    assignment.revoked_at
FROM client_user_assignments assignment
WHERE EXISTS (
    SELECT 1 FROM realm_users u WHERE u.id = 'rusr_' || md5(assignment.realm_subject_id)
);

INSERT INTO client_group_mappings (
    id, realm_id, client_id, realm_group_id, status, revision, metadata,
    created_by_user_id, created_at, updated_at, revoked_at
)
SELECT
    'cgm_' || substring(assignment.id FROM 5),
    assignment.realm_id,
    assignment.client_id,
    'rgrp_' || md5(assignment.realm_id || ':' || assignment.group_id),
    assignment.status,
    assignment.revision,
    assignment.metadata,
    'usr_' || substring(assignment.created_by_account_id FROM 5),
    assignment.created_at,
    assignment.updated_at,
    assignment.revoked_at
FROM client_group_assignments assignment
WHERE assignment.revoked_at IS NULL;

INSERT INTO identity_plane_provenance (legacy_kind, legacy_id, new_plane, new_kind, new_id)
SELECT 'client_user_assignment', assignment.id, 'application', 'client_user_mapping',
       'cum_' || substring(assignment.id FROM 5)
FROM client_user_assignments assignment
WHERE EXISTS (SELECT 1 FROM client_user_mappings m WHERE m.id = 'cum_' || substring(assignment.id FROM 5))
UNION ALL
SELECT 'client_group_assignment', assignment.id, 'application', 'client_group_mapping',
       'cgm_' || substring(assignment.id FROM 5)
FROM client_group_assignments assignment
WHERE assignment.revoked_at IS NULL;

-- Client scopes move to the `_mappings` name with no change of meaning.
INSERT INTO client_scope_mappings (id, realm_id, client_id, scope_id, created_at)
SELECT
    'csm_' || md5(allowed.client_id || ':' || allowed.scope_id),
    allowed.realm_id,
    allowed.client_id,
    allowed.scope_id,
    allowed.created_at
FROM client_allowed_scopes allowed;

-- ---------------------------------------------------------------------------
-- 11. Parity metrics
-- ---------------------------------------------------------------------------

-- Bounded evidence that the copy was faithful. Counts and booleans only: a parity report is durable
-- and operator-visible, so it must never contain an identifier, an address, or a secret.
--
-- The gate advances at cutover only if every `required` metric passed, which is enforced by the
-- cutover migration and by `identity_plane_parity_reports`' own CHECK that a verdict must follow
-- its numbers.

INSERT INTO identity_plane_parity_reports (id, metric, expected_count, actual_count, passed, required, phase)
SELECT
    'ipr_' || md5(metric || ':backfilled'),
    metric,
    expected_count,
    actual_count,
    expected_count = actual_count,
    required,
    'backfilled'
FROM (
    -- Every Account became exactly one management User.
    SELECT 'management_user_count' AS metric,
           (SELECT count(*) FROM accounts) AS expected_count,
           (SELECT count(*) FROM users) AS actual_count,
           TRUE AS required
    UNION ALL
    SELECT 'management_identifier_count',
           (SELECT count(*) FROM account_identifiers),
           (SELECT count(*) FROM user_identifiers),
           TRUE
    UNION ALL
    SELECT 'management_credential_count',
           (SELECT count(*) FROM account_password_credentials),
           (SELECT count(*) FROM user_credentials),
           TRUE
    UNION ALL
    SELECT 'management_session_count',
           (SELECT count(*) FROM account_sessions),
           (SELECT count(*) FROM user_sessions),
           TRUE
    UNION ALL
    SELECT 'management_session_lifecycle_mismatch',
           0,
           (SELECT count(*)
            FROM account_sessions legacy
            JOIN user_sessions migrated ON migrated.id = 'uss_' || substring(legacy.id FROM 5)
            WHERE (legacy.revoked_at IS NULL) <> (migrated.revoked_at IS NULL)
               OR legacy.expires_at <> migrated.expires_at),
           TRUE
    UNION ALL
    SELECT 'management_auth_attempt_count',
           (SELECT count(*) FROM account_auth_attempts),
           (SELECT count(*) FROM user_auth_attempts),
           TRUE
    UNION ALL
    SELECT 'management_signup_attempt_count',
           (SELECT count(*) FROM account_signup_attempts),
           (SELECT count(*) FROM user_signup_attempts),
           TRUE
    UNION ALL
    SELECT 'pending_management_signup_count',
           (SELECT count(*) FROM pending_account_signups),
           (SELECT count(*) FROM pending_user_signups),
           TRUE
    UNION ALL
    SELECT 'pending_management_signup_lifecycle_mismatch',
           0,
           (SELECT count(*)
            FROM pending_account_signups legacy
            JOIN pending_user_signups migrated ON migrated.id = 'pus_' || substring(legacy.id FROM 5)
            WHERE legacy.expires_at <> migrated.expires_at
               OR legacy.consumed_at IS DISTINCT FROM migrated.consumed_at),
           TRUE
    UNION ALL
    SELECT 'tenant_count',
           (SELECT count(*) FROM customer_workspaces),
           (SELECT count(*) FROM tenants),
           TRUE
    UNION ALL
    -- A Workspace User became a membership, not a second identity: the mapping count matches and
    -- the User count does not grow with it.
    SELECT 'tenant_user_mapping_count',
           (SELECT count(*) FROM workspace_users),
           (SELECT count(*) FROM tenant_user_mappings),
           TRUE
    UNION ALL
    SELECT 'tenant_invitation_count',
           (SELECT count(*) FROM workspace_membership_invitations),
           (SELECT count(*) FROM tenant_invitations),
           TRUE
    UNION ALL
    SELECT 'tenant_invitation_lifecycle_mismatch',
           0,
           (SELECT count(*)
            FROM workspace_membership_invitations legacy
            JOIN tenant_invitations migrated ON migrated.id = 'tin_' || substring(legacy.id FROM 6)
            WHERE legacy.status <> migrated.status
               OR legacy.expires_at <> migrated.expires_at
               OR legacy.activated_at IS DISTINCT FROM migrated.activated_at
               OR legacy.revoked_at IS DISTINCT FROM migrated.revoked_at),
           TRUE
    UNION ALL
    SELECT 'management_group_count',
           (SELECT count(*) FROM workspace_groups),
           (SELECT count(*) FROM groups),
           TRUE
    UNION ALL
    SELECT 'group_user_mapping_count',
           (SELECT count(*) FROM workspace_group_members),
           (SELECT count(*) FROM group_user_mappings),
           TRUE
    UNION ALL
    SELECT 'resource_set_count',
           (SELECT count(*) FROM workspace_resource_sets),
           (SELECT count(*) FROM resource_sets),
           TRUE
    UNION ALL
    -- Every legacy resource-set binding produced exactly one new-model mapping. Grant-generated
    -- resource-set mappings are additive, so new >= legacy; the exact legacy count must match.
    SELECT 'resource_set_resource_mapping_count',
           (SELECT count(*) FROM workspace_resource_set_bindings),
           (SELECT count(*)
            FROM workspace_resource_set_bindings binding
            WHERE EXISTS (
                SELECT 1 FROM resource_set_resource_mappings mapping
                WHERE mapping.id = 'rsm_' || substring(binding.id FROM 5)
            )),
           TRUE
    UNION ALL
    -- Active role assignments plus converted direct grants, one for one. Revoked ones are
    -- intentionally excluded on both sides.
    SELECT 'active_user_role_mapping_count',
           (SELECT count(*) FROM workspace_user_role_assignments
            WHERE revoked_at IS NULL AND (platform_scoped OR resource_set_id IS NOT NULL))
             + (SELECT count(*) FROM workspace_user_management_grants WHERE revoked_at IS NULL),
           (SELECT count(*) FROM user_role_mappings WHERE revoked_at IS NULL),
           TRUE
    UNION ALL
    -- Every converted grant's synthetic role holds exactly the permissions of the grant it came
    -- from. A discrepancy would silently widen or narrow authority.
    SELECT 'converted_grant_permission_parity',
           0,
           (SELECT count(*) FROM (
                SELECT grant_row.id
                FROM workspace_user_management_grants grant_row
                WHERE grant_row.revoked_at IS NULL
                  AND (SELECT count(*) FROM workspace_user_management_grant_permissions p
                       WHERE p.grant_id = grant_row.id)
                      <> (SELECT count(*) FROM role_permission_mappings rpm
                          WHERE rpm.role_id = (
                              SELECT urm.role_id FROM user_role_mappings urm
                              WHERE urm.id = 'urm_' || md5('grant:' || grant_row.id)
                          ))
           ) AS mismatched),
           TRUE
    UNION ALL
    SELECT 'active_group_role_mapping_count',
           (SELECT count(*) FROM workspace_group_role_assignments WHERE revoked_at IS NULL),
           (SELECT count(*) FROM group_role_mappings WHERE revoked_at IS NULL),
           TRUE
    UNION ALL
    SELECT 'realm_ownership_count',
           (SELECT count(*) FROM realms r
            WHERE EXISTS (SELECT 1 FROM customer_workspaces w WHERE w.id = r.workspace_id)),
           (SELECT count(*) FROM tenant_realm_mappings),
           TRUE
    UNION ALL
    SELECT 'realm_user_count',
           (SELECT count(*) FROM realm_user_subjects s
            WHERE EXISTS (SELECT 1 FROM workspace_users wu WHERE wu.id = s.workspace_user_id)),
           (SELECT count(*) FROM realm_users),
           TRUE
    UNION ALL
    -- No migrated Realm User may be able to authenticate: none has a credential, and every one that
    -- was not already disabled is `claim_required`.
    SELECT 'migrated_realm_users_have_no_credential',
           0,
           (SELECT count(*) FROM realm_user_credentials),
           TRUE
    UNION ALL
    SELECT 'active_client_user_access_count',
           (SELECT count(*) FROM client_user_assignments WHERE revoked_at IS NULL),
           (SELECT count(*) FROM client_user_mappings WHERE revoked_at IS NULL),
           TRUE
    UNION ALL
    SELECT 'active_client_group_access_count',
           (SELECT count(*) FROM client_group_assignments WHERE revoked_at IS NULL),
           (SELECT count(*) FROM client_group_mappings WHERE revoked_at IS NULL),
           TRUE
    UNION ALL
    SELECT 'client_scope_mapping_count',
           (SELECT count(*) FROM client_allowed_scopes),
           (SELECT count(*) FROM client_scope_mappings),
           TRUE
    UNION ALL
    -- The authority metric that matters most: every migrated role holds exactly the permissions its
    -- legacy role held. A single widened or narrowed role makes this fail and blocks the cutover.
    SELECT 'migrated_role_permission_sets_are_identical',
           0,
           (SELECT count(*) FROM (
                SELECT provenance.new_id
                FROM identity_plane_provenance provenance
                WHERE provenance.legacy_kind = 'management_role'
                GROUP BY provenance.new_id, provenance.legacy_id
                HAVING
                    (SELECT count(*) FROM role_permission_mappings m WHERE m.role_id = provenance.new_id)
                    <> (SELECT count(*) FROM management_role_permissions p
                        WHERE p.role_id = split_part(provenance.legacy_id, ':', 2))
           ) AS mismatched),
           TRUE
    UNION ALL
    -- Provenance is complete for every identity that moved, so no historical audit event becomes
    -- unattributable.
    SELECT 'identity_provenance_complete',
           (SELECT count(*) FROM accounts)
             + (SELECT count(*) FROM customer_workspaces)
             + (SELECT count(*) FROM workspace_users)
             + (SELECT count(*) FROM realm_user_subjects s
                WHERE EXISTS (SELECT 1 FROM workspace_users wu WHERE wu.id = s.workspace_user_id)),
           (SELECT count(*) FROM identity_plane_provenance
            WHERE legacy_kind IN ('account', 'workspace', 'workspace_user', 'realm_user_subject')),
           TRUE
) AS metrics;

-- Advance to the backfilled phase. Reads still use the legacy model; this only records that the
-- copy has happened and that its evidence is available for the cutover gate to check.
UPDATE identity_plane_migration_gate
SET phase = 'backfilled', updated_at = NOW()
WHERE singleton;
