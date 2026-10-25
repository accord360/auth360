CREATE TABLE operator_principals (
    id TEXT PRIMARY KEY CHECK (id LIKE 'opr\_%' ESCAPE '\'),
    login_name TEXT NOT NULL UNIQUE CHECK (login_name = lower(login_name) AND login_name ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE operator_credentials (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ocd\_%' ESCAPE '\'),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    CHECK (expires_at IS NULL OR expires_at > created_at)
);
CREATE UNIQUE INDEX operator_credentials_one_active_idx
    ON operator_credentials(operator_id) WHERE status = 'active' AND revoked_at IS NULL;

CREATE TABLE management_permissions (
    code TEXT PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]{1,63}$'),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 300)
);

CREATE TABLE operator_roles (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rol\_%' ESCAPE '\'),
    code TEXT NOT NULL UNIQUE CHECK (code ~ '^[a-z][a-z0-9_]{1,63}$'),
    name TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    permits_platform_scope BOOLEAN NOT NULL DEFAULT FALSE,
    built_in BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE operator_role_permissions (
    role_id TEXT NOT NULL REFERENCES operator_roles(id),
    permission_code TEXT NOT NULL REFERENCES management_permissions(code),
    PRIMARY KEY(role_id, permission_code)
);

CREATE TABLE authorization_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO authorization_state(singleton) VALUES (TRUE) ON CONFLICT DO NOTHING;

CREATE TABLE operator_role_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ora\_%' ESCAPE '\'),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    role_id TEXT NOT NULL REFERENCES operator_roles(id),
    realm_id TEXT NULL REFERENCES realms(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    UNIQUE NULLS NOT DISTINCT(operator_id, role_id, realm_id)
);
CREATE INDEX operator_assignments_active_idx ON operator_role_assignments(operator_id, realm_id)
    WHERE revoked_at IS NULL;

CREATE FUNCTION validate_operator_assignment_scope() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE allows_platform BOOLEAN;
BEGIN
    SELECT permits_platform_scope INTO allows_platform FROM operator_roles WHERE id = NEW.role_id;
    IF NEW.realm_id IS NULL AND NOT allows_platform THEN
        RAISE EXCEPTION 'role does not permit platform scope' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER operator_assignment_scope BEFORE INSERT OR UPDATE ON operator_role_assignments
    FOR EACH ROW EXECUTE FUNCTION validate_operator_assignment_scope();

CREATE TABLE operator_bootstrap_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    completed_at TIMESTAMPTZ NULL,
    disabled_at TIMESTAMPTZ NULL,
    initial_operator_id TEXT NULL REFERENCES operator_principals(id),
    CHECK (disabled_at IS NULL OR completed_at IS NOT NULL)
);
INSERT INTO operator_bootstrap_state(singleton) VALUES (TRUE) ON CONFLICT DO NOTHING;

CREATE TABLE operator_auth_attempts (
    login_fingerprint BYTEA NOT NULL CHECK (octet_length(login_fingerprint) = 32),
    source_fingerprint BYTEA NOT NULL CHECK (octet_length(source_fingerprint) = 32),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY(login_fingerprint, source_fingerprint)
);

CREATE TABLE operator_sessions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ses\_%' ESCAPE '\'),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    client_id TEXT NOT NULL,
    realm_id TEXT NOT NULL,
    session_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(session_verifier) = 32),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    authorization_revision BIGINT NOT NULL CHECK (authorization_revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY(realm_id, client_id) REFERENCES oauth_clients(realm_id, id),
    CHECK (expires_at > created_at)
);
CREATE INDEX operator_sessions_active_idx ON operator_sessions(operator_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE oauth_authorization_interactions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'int\_%' ESCAPE '\'),
    handle_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(handle_verifier) = 32),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    state_digest BYTEA NOT NULL CHECK (octet_length(state_digest) = 32),
    state_value TEXT NOT NULL CHECK (length(state_value) BETWEEN 16 AND 512),
    scopes TEXT[] NOT NULL,
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) BETWEEN 43 AND 128),
    operator_id TEXT NULL REFERENCES operator_principals(id),
    session_id TEXT NULL REFERENCES operator_sessions(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    FOREIGN KEY(realm_id, client_id, redirect_uri) REFERENCES client_redirect_uris(realm_id, client_id, redirect_uri),
    CHECK (expires_at > created_at)
);
CREATE INDEX authorization_interactions_expiry_idx ON oauth_authorization_interactions(expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE oauth_authorization_codes (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cod\_%' ESCAPE '\'),
    code_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(code_verifier) = 32),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    session_id TEXT NOT NULL REFERENCES operator_sessions(id),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scopes TEXT[] NOT NULL,
    code_challenge TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    FOREIGN KEY(realm_id, client_id, redirect_uri) REFERENCES client_redirect_uris(realm_id, client_id, redirect_uri),
    CHECK (expires_at > created_at)
);
CREATE INDEX authorization_codes_expiry_idx ON oauth_authorization_codes(expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE operator_access_tokens (
    id TEXT PRIMARY KEY CHECK (id LIKE 'atk\_%' ESCAPE '\'),
    token_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(token_verifier) = 32),
    session_id TEXT NOT NULL REFERENCES operator_sessions(id),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    client_id TEXT NOT NULL,
    audience TEXT NOT NULL,
    authorization_revision BIGINT NOT NULL,
    session_revision BIGINT NOT NULL,
    scopes TEXT[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    CHECK (expires_at > created_at)
);
CREATE INDEX access_tokens_active_idx ON operator_access_tokens(token_verifier, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE operator_refresh_families (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rfm\_%' ESCAPE '\'),
    session_id TEXT NOT NULL REFERENCES operator_sessions(id),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    client_id TEXT NOT NULL,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 3),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    CHECK (expires_at > created_at)
);

CREATE TABLE operator_refresh_tokens (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rtk\_%' ESCAPE '\'),
    family_id TEXT NOT NULL REFERENCES operator_refresh_families(id),
    token_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(token_verifier) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    replacement_id TEXT NULL REFERENCES operator_refresh_tokens(id),
    CHECK (expires_at > created_at)
);
CREATE INDEX refresh_tokens_active_idx ON operator_refresh_tokens(token_verifier, expires_at)
    WHERE consumed_at IS NULL;

ALTER TABLE audit_events
    ADD COLUMN actor_operator_id TEXT NULL REFERENCES operator_principals(id),
    ADD COLUMN actor_session_id TEXT NULL REFERENCES operator_sessions(id),
    ADD COLUMN actor_client_id TEXT NULL,
    ADD COLUMN correlation_id TEXT NULL CHECK (correlation_id IS NULL OR length(correlation_id) <= 128);

INSERT INTO management_permissions(code, description) VALUES
('platform_manage','Manage platform configuration'), ('realm_read','Read realms'), ('realm_manage','Manage realms'),
('user_read','Read future users'), ('user_manage','Manage future users'), ('agent_read','Read future agents'),
('agent_manage','Manage future agents'), ('service_read','Read future services'), ('service_manage','Manage future services'),
('workload_read','Read future workloads'), ('workload_manage','Manage future workloads'), ('client_read','Read OAuth clients'),
('client_manage','Manage OAuth clients'), ('resource_read','Read resources and scopes'), ('resource_manage','Manage resources and scopes'),
('role_read','Read roles and assignments'), ('role_manage','Manage roles and assignments'), ('grant_read','Read future grants'),
('grant_manage','Manage future grants'), ('policy_read','Read future policies'), ('policy_manage','Manage future policies'),
('relationship_read','Read future relationships'), ('relationship_manage','Manage future relationships'),
('delegation_read','Read future delegations'), ('delegation_manage','Manage future delegations'),
('delegation_revoke','Revoke future delegations'), ('approval_read','Read future approvals'),
('approval_manage','Manage future approvals'), ('session_read','Read operator sessions'), ('session_revoke','Revoke operator sessions'),
('audit_read','Read security audit events'), ('authorization_decision_read','Read future authorization decisions'),
('keys_read','Read signing keys'), ('keys_rotate','Rotate signing keys'), ('connection_read','Read future connections'),
('connection_manage','Manage future connections') ON CONFLICT DO NOTHING;

INSERT INTO operator_roles(id, code, name, permits_platform_scope, built_in) VALUES
('rol_platform_administrator','platform_administrator','Platform Administrator',TRUE,TRUE),
('rol_realm_administrator','realm_administrator','Realm Administrator',FALSE,TRUE),
('rol_security_administrator','security_administrator','Security Administrator',FALSE,TRUE),
('rol_developer','developer','Developer',FALSE,TRUE),
('rol_agent_operator','agent_operator','Agent Operator',FALSE,TRUE),
('rol_auditor','auditor','Auditor',FALSE,TRUE) ON CONFLICT DO NOTHING;

INSERT INTO operator_role_permissions(role_id, permission_code)
SELECT 'rol_platform_administrator', code FROM management_permissions ON CONFLICT DO NOTHING;
INSERT INTO operator_role_permissions(role_id, permission_code) VALUES
('rol_realm_administrator','realm_read'),('rol_realm_administrator','realm_manage'),('rol_realm_administrator','client_read'),
('rol_realm_administrator','client_manage'),('rol_realm_administrator','resource_read'),('rol_realm_administrator','resource_manage'),
('rol_realm_administrator','keys_read'),('rol_realm_administrator','audit_read'),('rol_security_administrator','realm_read'),
('rol_security_administrator','role_read'),('rol_security_administrator','role_manage'),('rol_security_administrator','session_read'),
('rol_security_administrator','session_revoke'),('rol_security_administrator','audit_read'),('rol_security_administrator','keys_read'),
('rol_security_administrator','keys_rotate'),('rol_developer','realm_read'),('rol_developer','client_read'),
('rol_developer','client_manage'),('rol_developer','resource_read'),('rol_developer','resource_manage'),
('rol_agent_operator','realm_read'),('rol_agent_operator','agent_read'),('rol_agent_operator','agent_manage'),
('rol_agent_operator','session_read'),('rol_agent_operator','session_revoke'),('rol_auditor','realm_read'),
('rol_auditor','client_read'),('rol_auditor','resource_read'),('rol_auditor','role_read'),
('rol_auditor','session_read'),('rol_auditor','audit_read'),('rol_auditor','keys_read') ON CONFLICT DO NOTHING;
