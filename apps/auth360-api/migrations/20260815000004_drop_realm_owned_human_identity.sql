-- Remove the Realm-owned human identity root, completing the cutover to a
-- single human identity model.
--
-- A Realm is an issuer boundary, not an authentication boundary: humans
-- authenticate once against their Account, and `realm_user_subjects` names them
-- inside a Realm's protocol context. The Realm-owned `users` root, its
-- identifiers and password credentials, and the per-Realm authentication
-- session storage built on them therefore have no remaining reader.
--
-- Migration 20260815000002 already backfilled every Realm User into a Workspace
-- User plus a Realm subject, preserving `usr_` identifiers so emitted audit and
-- protocol references stay meaningful. This migration is forward-only and
-- destroys the legacy rows; the provenance needed to interpret historical audit
-- evidence is retained under neutral names.

INSERT INTO unified_identity_migration_reports(metric, bounded_count)
VALUES
    ('final_cutover_realm_users', (SELECT COUNT(*) FROM users)),
    ('final_cutover_realm_user_identifiers', (SELECT COUNT(*) FROM user_identifiers)),
    ('final_cutover_realm_user_credentials', (
        SELECT COUNT(*) FROM user_password_credentials
    )),
    ('final_cutover_realm_user_sessions', (
        SELECT COUNT(*) FROM user_sessions WHERE revoked_at IS NULL
    ))
ON CONFLICT (metric) DO UPDATE
SET bounded_count = EXCLUDED.bounded_count,
    recorded_at = NOW();

-- Revoke every surviving per-Realm human session before its storage is removed,
-- so no live authentication state is discarded silently.
UPDATE user_sessions
SET revoked_at = COALESCE(revoked_at, NOW()),
    revocation_reason = COALESCE(revocation_reason, 'unified_identity_cutover')
WHERE revoked_at IS NULL;

-- Migration provenance keeps the legacy identifiers as opaque historical values
-- rather than as live references into a removed identity root.
ALTER TABLE audit_event_identity_migration_provenance
    DROP CONSTRAINT audit_event_legacy_identity_provenanc_legacy_realm_user_id_fkey;

ALTER TABLE legacy_realm_user_identity_mappings
    DROP CONSTRAINT legacy_realm_user_identity_mappings_realm_id_principal_id_fkey;

-- Dropped in dependency order: sessions and interactions reference credentials
-- and principals, credentials and identifiers reference users, users reference
-- principals.
DROP TABLE user_sessions;
DROP TABLE user_authentication_interactions;
DROP TABLE user_auth_attempts;
DROP TABLE user_password_credentials;
DROP TABLE user_identifiers;
DROP TABLE users;
DROP TABLE principals;

UPDATE unified_identity_cutover_state
SET cleanup_completed = TRUE,
    completed_at = NOW()
WHERE singleton = TRUE;
