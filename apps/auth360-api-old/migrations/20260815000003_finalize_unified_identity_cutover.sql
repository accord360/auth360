-- Finalize the Account/Workspace User cutover after the parity and rollback
-- windows. This migration is intentionally forward-only: legacy credentials
-- and sessions are revoked before their storage is removed, while audit
-- migration provenance is retained under neutral names.

INSERT INTO unified_identity_migration_reports(metric, bounded_count)
VALUES
    ('final_cutover_legacy_sessions', (
        SELECT COUNT(*) FROM operator_sessions
        WHERE revoked_at IS NULL
    )),
    ('final_cutover_legacy_access_tokens', (
        SELECT COUNT(*) FROM operator_access_tokens
        WHERE revoked_at IS NULL
    )),
    ('final_cutover_legacy_refresh_families', (
        SELECT COUNT(*) FROM operator_refresh_families
        WHERE revoked_at IS NULL
    )),
    ('final_cutover_legacy_authorization_codes', (
        SELECT COUNT(*) FROM oauth_authorization_codes
        WHERE consumed_at IS NULL
    ))
ON CONFLICT (metric) DO UPDATE
SET bounded_count = EXCLUDED.bounded_count,
    recorded_at = NOW();

UPDATE account_refresh_tokens token
SET consumed_at = COALESCE(token.consumed_at, NOW())
FROM account_refresh_families family
JOIN account_sessions session ON session.id = family.account_session_id
WHERE token.family_id = family.id
  AND session.authentication_method = 'legacy_exchange';

UPDATE account_refresh_families family
SET revoked_at = COALESCE(family.revoked_at, NOW()),
    revision = family.revision + 1
FROM account_sessions session
WHERE session.id = family.account_session_id
  AND session.authentication_method = 'legacy_exchange';

UPDATE account_sessions
SET revoked_at = COALESCE(revoked_at, NOW()),
    revocation_reason = COALESCE(revocation_reason, 'final_identity_cutover'),
    revision = revision + 1
WHERE authentication_method = 'legacy_exchange';

UPDATE accounts account
SET revision = account.revision + 1,
    security_revision = account.security_revision + 1,
    updated_at = NOW()
WHERE account.id IN (SELECT mapping.account_id FROM legacy_operator_account_mappings mapping);

UPDATE workspace_users workspace_user
SET revision = workspace_user.revision + 1,
    authorization_revision = workspace_user.authorization_revision + 1,
    updated_at = NOW()
WHERE workspace_user.id IN (
    SELECT mapping.workspace_user_id FROM legacy_operator_workspace_user_mappings mapping
);

UPDATE authorization_state
SET revision = revision + 1,
    updated_at = NOW()
WHERE singleton = TRUE;

-- Preserve immutable audit provenance without retaining a dependency on the
-- removed identity root.
ALTER TABLE audit_event_legacy_identity_provenance
    DROP CONSTRAINT audit_event_legacy_identity_provenance_legacy_operator_id_fkey,
    DROP CONSTRAINT audit_event_legacy_identity_provenance_check;
ALTER TABLE audit_event_legacy_identity_provenance
    RENAME COLUMN legacy_operator_id TO migrated_identity_id;
ALTER TABLE audit_event_legacy_identity_provenance
    RENAME COLUMN legacy_realm_user_id TO migrated_realm_principal_id;
ALTER TABLE audit_event_legacy_identity_provenance
    RENAME TO audit_event_identity_migration_provenance;
ALTER TABLE audit_event_identity_migration_provenance
    ADD CONSTRAINT audit_event_identity_migration_provenance_source_check
    CHECK (migrated_identity_id IS NOT NULL OR migrated_realm_principal_id IS NOT NULL);

DROP FUNCTION backfill_unified_identity();
DROP FUNCTION canonical_management_permission_code(TEXT);

ALTER TABLE pending_account_signups DROP COLUMN legacy_signup_id;

UPDATE workspace_membership_invitations
SET status = 'revoked',
    revoked_at = COALESCE(revoked_at, NOW()),
    revision = revision + 1,
    updated_at = NOW()
WHERE status = 'pending'
  AND activation_verifier IS NULL;
ALTER TABLE workspace_membership_invitations
    DROP CONSTRAINT workspace_membership_invitations_check,
    DROP COLUMN legacy_invitation_id,
    ADD CONSTRAINT workspace_membership_invitations_activation_source_check
        CHECK (status <> 'pending' OR activation_verifier IS NOT NULL);

CREATE OR REPLACE FUNCTION reject_management_ownership_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id THEN
        RAISE EXCEPTION 'management ownership is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

ALTER TABLE realms DROP COLUMN created_by_operator_id;
ALTER TABLE oauth_clients DROP COLUMN created_by_operator_id;
ALTER TABLE resource_servers DROP COLUMN created_by_operator_id;
ALTER TABLE scopes DROP COLUMN created_by_operator_id;
ALTER TABLE audit_events
    DROP COLUMN actor_operator_id,
    DROP COLUMN actor_session_id;

DROP TABLE console_bff_sessions;
DROP TABLE console_login_attempts;
DROP TABLE oauth_authorization_codes;
DROP TABLE oauth_authorization_interactions;
DROP TABLE operator_access_tokens;
DROP TABLE operator_refresh_tokens;
DROP TABLE operator_refresh_families;
DROP TABLE operator_sessions;

DROP TABLE pending_management_invitation_permissions;
DROP TABLE pending_management_invitations;
DROP TABLE management_access_grant_permissions;
DROP TABLE management_access_grants;
DROP TABLE customer_workspace_memberships;
DROP TABLE pending_operator_signups;
DROP TABLE operator_signup_attempts;
DROP TABLE operator_email_identifiers;
DROP TABLE legacy_operator_workspace_user_mappings;
DROP TABLE legacy_operator_account_mappings;

DROP TABLE operator_role_assignments;
DROP FUNCTION validate_operator_assignment_scope();
DROP TABLE operator_role_permissions;
DROP TABLE operator_roles;
DROP TABLE operator_credentials;
DROP TABLE operator_auth_attempts;
DROP TABLE operator_bootstrap_state;
DROP TABLE operator_principals;
DROP TABLE management_permissions;

CREATE TABLE unified_identity_cutover_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    phase TEXT NOT NULL CHECK (phase = 'complete'),
    cleanup_completed BOOLEAN NOT NULL,
    authorization_revision BIGINT NOT NULL CHECK (authorization_revision > 0),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO unified_identity_cutover_state(
    singleton, phase, cleanup_completed, authorization_revision
)
SELECT TRUE, 'complete', TRUE, revision
FROM authorization_state
WHERE singleton = TRUE;
