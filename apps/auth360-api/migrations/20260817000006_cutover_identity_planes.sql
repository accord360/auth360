-- Cutover phase: recompute the backfill invariants immediately before making the new identity
-- planes authoritative. This is deliberately a forward-only gate: a failed check aborts this
-- migration and leaves the database in `backfilled`, where it can be repaired safely.

SELECT pg_advisory_xact_lock(360202608170006);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM identity_plane_migration_gate
        WHERE singleton = TRUE AND phase = 'backfilled'
    ) THEN
        RAISE EXCEPTION 'identity-plane cutover requires the backfilled phase';
    END IF;
END $$;

CREATE TEMP TABLE identity_plane_cutover_metrics (
    metric TEXT PRIMARY KEY,
    expected_count BIGINT NOT NULL,
    actual_count BIGINT NOT NULL,
    required BOOLEAN NOT NULL
) ON COMMIT DROP;

INSERT INTO identity_plane_cutover_metrics (metric, expected_count, actual_count, required)
SELECT metric, expected_count, actual_count, required
FROM (
    SELECT 'management_user_count' AS metric,
           (SELECT count(*) FROM accounts) AS expected_count,
           (SELECT count(*) FROM users) AS actual_count,
           TRUE AS required
    UNION ALL SELECT 'management_identifier_count',
           (SELECT count(*) FROM account_identifiers), (SELECT count(*) FROM user_identifiers), TRUE
    UNION ALL SELECT 'management_credential_count',
           (SELECT count(*) FROM account_password_credentials), (SELECT count(*) FROM user_credentials), TRUE
    UNION ALL SELECT 'management_session_count',
           (SELECT count(*) FROM account_sessions), (SELECT count(*) FROM user_sessions), TRUE
    UNION ALL SELECT 'management_session_lifecycle_mismatch', 0,
           (SELECT count(*) FROM account_sessions legacy
            JOIN user_sessions migrated ON migrated.id = 'uss_' || substring(legacy.id FROM 5)
            WHERE (legacy.revoked_at IS NULL) <> (migrated.revoked_at IS NULL)
               OR legacy.expires_at <> migrated.expires_at), TRUE
    UNION ALL SELECT 'management_auth_attempt_count',
           (SELECT count(*) FROM account_auth_attempts), (SELECT count(*) FROM user_auth_attempts), TRUE
    UNION ALL SELECT 'management_signup_attempt_count',
           (SELECT count(*) FROM account_signup_attempts), (SELECT count(*) FROM user_signup_attempts), TRUE
    UNION ALL SELECT 'pending_management_signup_count',
           (SELECT count(*) FROM pending_account_signups), (SELECT count(*) FROM pending_user_signups), TRUE
    UNION ALL SELECT 'pending_management_signup_lifecycle_mismatch', 0,
           (SELECT count(*) FROM pending_account_signups legacy
            JOIN pending_user_signups migrated ON migrated.id = 'pus_' || substring(legacy.id FROM 5)
            WHERE legacy.expires_at <> migrated.expires_at
               OR legacy.consumed_at IS DISTINCT FROM migrated.consumed_at), TRUE
    UNION ALL SELECT 'tenant_count',
           (SELECT count(*) FROM customer_workspaces), (SELECT count(*) FROM tenants), TRUE
    UNION ALL SELECT 'tenant_user_mapping_count',
           (SELECT count(*) FROM workspace_users), (SELECT count(*) FROM tenant_user_mappings), TRUE
    UNION ALL SELECT 'tenant_invitation_count',
           (SELECT count(*) FROM workspace_membership_invitations), (SELECT count(*) FROM tenant_invitations), TRUE
    UNION ALL SELECT 'tenant_invitation_lifecycle_mismatch', 0,
           (SELECT count(*) FROM workspace_membership_invitations legacy
            JOIN tenant_invitations migrated ON migrated.id = 'tin_' || substring(legacy.id FROM 6)
            WHERE legacy.status <> migrated.status
               OR legacy.expires_at <> migrated.expires_at
               OR legacy.activated_at IS DISTINCT FROM migrated.activated_at
               OR legacy.revoked_at IS DISTINCT FROM migrated.revoked_at), TRUE
    UNION ALL SELECT 'management_group_count',
           (SELECT count(*) FROM workspace_groups), (SELECT count(*) FROM groups), TRUE
    UNION ALL SELECT 'group_user_mapping_count',
           (SELECT count(*) FROM workspace_group_members), (SELECT count(*) FROM group_user_mappings), TRUE
    UNION ALL SELECT 'resource_set_count',
           (SELECT count(*) FROM workspace_resource_sets), (SELECT count(*) FROM resource_sets), TRUE
    UNION ALL SELECT 'resource_set_resource_mapping_count',
           (SELECT count(*) FROM workspace_resource_set_bindings),
           (SELECT count(*) FROM workspace_resource_set_bindings binding
            WHERE EXISTS (SELECT 1 FROM resource_set_resource_mappings mapping
                          WHERE mapping.id = 'rsm_' || substring(binding.id FROM 5))), TRUE
    UNION ALL SELECT 'active_user_role_mapping_count',
           (SELECT count(*) FROM workspace_user_role_assignments
            WHERE revoked_at IS NULL AND (platform_scoped OR resource_set_id IS NOT NULL))
             + (SELECT count(*) FROM workspace_user_management_grants WHERE revoked_at IS NULL),
           (SELECT count(*) FROM user_role_mappings WHERE revoked_at IS NULL), TRUE
    UNION ALL SELECT 'converted_grant_permission_parity', 0,
           (SELECT count(*) FROM (
                SELECT grant_row.id
                FROM workspace_user_management_grants grant_row
                WHERE grant_row.revoked_at IS NULL
                  AND (SELECT count(*) FROM workspace_user_management_grant_permissions p
                       WHERE p.grant_id = grant_row.id)
                      <> (SELECT count(*) FROM role_permission_mappings rpm
                          WHERE rpm.role_id = (SELECT urm.role_id FROM user_role_mappings urm
                                               WHERE urm.id = 'urm_' || md5('grant:' || grant_row.id)))
            ) AS mismatched), TRUE
    UNION ALL SELECT 'active_group_role_mapping_count',
           (SELECT count(*) FROM workspace_group_role_assignments WHERE revoked_at IS NULL),
           (SELECT count(*) FROM group_role_mappings WHERE revoked_at IS NULL), TRUE
    UNION ALL SELECT 'realm_ownership_count',
           (SELECT count(*) FROM realms r WHERE EXISTS (SELECT 1 FROM customer_workspaces w WHERE w.id = r.workspace_id)),
           (SELECT count(*) FROM tenant_realm_mappings), TRUE
    UNION ALL SELECT 'realm_user_count',
           (SELECT count(*) FROM realm_user_subjects s WHERE EXISTS (SELECT 1 FROM workspace_users wu WHERE wu.id = s.workspace_user_id)),
           (SELECT count(*) FROM realm_users), TRUE
    UNION ALL SELECT 'migrated_realm_users_have_no_credential', 0,
           (SELECT count(*) FROM realm_user_credentials), TRUE
    UNION ALL SELECT 'active_client_user_access_count',
           (SELECT count(*) FROM client_user_assignments WHERE revoked_at IS NULL),
           (SELECT count(*) FROM client_user_mappings WHERE revoked_at IS NULL), TRUE
    UNION ALL SELECT 'active_client_group_access_count',
           (SELECT count(*) FROM client_group_assignments WHERE revoked_at IS NULL),
           (SELECT count(*) FROM client_group_mappings WHERE revoked_at IS NULL), TRUE
    UNION ALL SELECT 'client_scope_mapping_count',
           (SELECT count(*) FROM client_allowed_scopes), (SELECT count(*) FROM client_scope_mappings), TRUE
    UNION ALL SELECT 'migrated_role_permission_sets_are_identical', 0,
           (SELECT count(*) FROM (
                SELECT provenance.new_id
                FROM identity_plane_provenance provenance
                WHERE provenance.legacy_kind = 'management_role'
                GROUP BY provenance.new_id, provenance.legacy_id
                HAVING (SELECT count(*) FROM role_permission_mappings m WHERE m.role_id = provenance.new_id)
                    <> (SELECT count(*) FROM management_role_permissions p
                        WHERE p.role_id = split_part(provenance.legacy_id, ':', 2))
            ) AS mismatched), TRUE
    UNION ALL SELECT 'identity_provenance_complete',
           (SELECT count(*) FROM accounts) + (SELECT count(*) FROM customer_workspaces)
             + (SELECT count(*) FROM workspace_users)
             + (SELECT count(*) FROM realm_user_subjects s
                WHERE EXISTS (SELECT 1 FROM workspace_users wu WHERE wu.id = s.workspace_user_id)),
           (SELECT count(*) FROM identity_plane_provenance
            WHERE legacy_kind IN ('account', 'workspace', 'workspace_user', 'realm_user_subject')), TRUE
) AS metrics;

-- The report is durable evidence of the second, immediately-pre-cutover measurement. It contains
-- only aggregate values, never identifiers or credentials.
INSERT INTO identity_plane_parity_reports (
    id, metric, expected_count, actual_count, passed, required, phase
)
SELECT
    'ipr_' || md5(metric || ':cutover'), metric, expected_count, actual_count,
    expected_count = actual_count, required, 'cutover'
FROM identity_plane_cutover_metrics;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM identity_plane_parity_reports
        WHERE phase = 'cutover' AND required AND NOT passed
    ) THEN
        RAISE EXCEPTION 'identity-plane cutover parity check failed';
    END IF;

    UPDATE identity_plane_migration_gate
    SET phase = 'cutover', updated_at = NOW()
    WHERE singleton = TRUE AND phase = 'backfilled';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'identity-plane cutover gate was changed concurrently';
    END IF;
END $$;
