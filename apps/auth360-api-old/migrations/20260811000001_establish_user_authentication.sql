ALTER TABLE principals
    ADD COLUMN security_revision BIGINT NOT NULL DEFAULT 1 CHECK (security_revision > 0);

ALTER TABLE user_password_credentials
    ADD COLUMN last_used_at TIMESTAMPTZ NULL,
    ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE TABLE user_authentication_interactions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'uai\_%' ESCAPE '\'),
    handle_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(handle_verifier) = 32),
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    continuation_kind TEXT NOT NULL DEFAULT 'hosted' CHECK (continuation_kind = 'hosted'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX user_authentication_interactions_expiry_idx
    ON user_authentication_interactions (expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE user_auth_attempts (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    source_fingerprint BYTEA NOT NULL CHECK (octet_length(source_fingerprint) = 32),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY (realm_id, source_fingerprint)
);

CREATE TABLE user_sessions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'uss\_%' ESCAPE '\'),
    handle_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(handle_verifier) = 32),
    realm_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    authentication_method TEXT NOT NULL CHECK (authentication_method = 'password'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    security_revision BIGINT NOT NULL CHECK (security_revision > 0),
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revocation_reason TEXT NULL CHECK (revocation_reason IS NULL OR length(revocation_reason) BETWEEN 1 AND 64),
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, principal_id)
        REFERENCES principals(realm_id, id)
        ON DELETE RESTRICT,
    FOREIGN KEY (realm_id, credential_id)
        REFERENCES user_password_credentials(realm_id, id)
        ON DELETE RESTRICT,
    CHECK (idle_expires_at > authenticated_at),
    CHECK (absolute_expires_at >= idle_expires_at),
    CHECK (last_activity_at >= authenticated_at AND last_activity_at <= absolute_expires_at),
    CHECK (
        (status = 'active' AND revoked_at IS NULL AND revocation_reason IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
    )
);

CREATE INDEX user_sessions_resolution_idx
    ON user_sessions (handle_verifier, idle_expires_at, absolute_expires_at)
    WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX user_sessions_user_created_idx
    ON user_sessions (realm_id, principal_id, authenticated_at DESC, id DESC);
CREATE INDEX user_sessions_active_user_idx
    ON user_sessions (realm_id, principal_id, absolute_expires_at)
    WHERE status = 'active' AND revoked_at IS NULL;

CREATE FUNCTION reject_user_session_identity_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.realm_id IS DISTINCT FROM OLD.realm_id
        OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
        OR NEW.credential_id IS DISTINCT FROM OLD.credential_id
        OR NEW.authentication_method IS DISTINCT FROM OLD.authentication_method
        OR NEW.authenticated_at IS DISTINCT FROM OLD.authenticated_at
        OR NEW.absolute_expires_at IS DISTINCT FROM OLD.absolute_expires_at THEN
        RAISE EXCEPTION 'user session identity fields are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER user_sessions_identity_immutable
    BEFORE UPDATE ON user_sessions
    FOR EACH ROW EXECUTE FUNCTION reject_user_session_identity_change();

INSERT INTO management_permissions(code, description) VALUES
('user_session_read', 'Read Realm User Session metadata'),
('user_session_revoke', 'Revoke one Realm User Session'),
('user_session_revoke_all', 'Revoke all Realm User Sessions for one User')
ON CONFLICT (code) DO UPDATE SET description = EXCLUDED.description;

INSERT INTO operator_role_permissions(role_id, permission_code) VALUES
('rol_platform_administrator', 'user_session_read'),
('rol_platform_administrator', 'user_session_revoke'),
('rol_platform_administrator', 'user_session_revoke_all'),
('rol_realm_administrator', 'user_session_read'),
('rol_realm_administrator', 'user_session_revoke'),
('rol_realm_administrator', 'user_session_revoke_all'),
('rol_security_administrator', 'user_session_read'),
('rol_security_administrator', 'user_session_revoke'),
('rol_security_administrator', 'user_session_revoke_all'),
('rol_auditor', 'user_session_read')
ON CONFLICT DO NOTHING;

UPDATE authorization_state
SET revision = revision + 1,
    updated_at = NOW()
WHERE singleton = TRUE;
