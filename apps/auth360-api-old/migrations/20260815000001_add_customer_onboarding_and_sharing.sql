CREATE TABLE customer_workspaces (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wsp\_%' ESCAPE '\'),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (id, status)
);

INSERT INTO customer_workspaces (id, name)
VALUES ('wsp_legacy_platform', 'Legacy platform workspace')
ON CONFLICT DO NOTHING;

CREATE TABLE operator_email_identifiers (
    id TEXT PRIMARY KEY CHECK (id LIKE 'oei\_%' ESCAPE '\'),
    operator_id TEXT NOT NULL UNIQUE REFERENCES operator_principals(id),
    normalized_email TEXT NOT NULL UNIQUE
        CHECK (normalized_email = lower(normalized_email)
            AND length(normalized_email) BETWEEN 3 AND 320
            AND normalized_email ~ '^[^[:space:]@]+@[^[:space:]@]+$'),
    verified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE customer_workspace_memberships (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wmb\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    UNIQUE (workspace_id, operator_id)
);
CREATE INDEX customer_workspace_memberships_active_operator_idx
    ON customer_workspace_memberships(operator_id, workspace_id)
    WHERE revoked_at IS NULL;

CREATE TABLE pending_operator_signups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'psg\_%' ESCAPE '\'),
    normalized_email TEXT NOT NULL UNIQUE
        CHECK (normalized_email = lower(normalized_email)
            AND length(normalized_email) BETWEEN 3 AND 320
            AND normalized_email ~ '^[^[:space:]@]+@[^[:space:]@]+$'),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    workspace_name TEXT NOT NULL CHECK (length(trim(workspace_name)) BETWEEN 1 AND 200),
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    verification_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(verification_verifier) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resend_count INTEGER NOT NULL DEFAULT 0 CHECK (resend_count BETWEEN 0 AND 1000),
    CHECK (expires_at > created_at)
);
CREATE INDEX pending_operator_signups_active_expiry_idx
    ON pending_operator_signups(expires_at) WHERE consumed_at IS NULL;

CREATE TABLE operator_signup_attempts (
    email_fingerprint BYTEA NOT NULL CHECK (octet_length(email_fingerprint) = 32),
    source_fingerprint BYTEA NOT NULL CHECK (octet_length(source_fingerprint) = 32),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY (email_fingerprint, source_fingerprint)
);

ALTER TABLE realms ADD COLUMN workspace_id TEXT;
UPDATE realms SET workspace_id = 'wsp_legacy_platform' WHERE workspace_id IS NULL;
ALTER TABLE realms
    ALTER COLUMN workspace_id SET NOT NULL,
    ALTER COLUMN workspace_id SET DEFAULT 'wsp_legacy_platform',
    ADD COLUMN created_by_operator_id TEXT NULL REFERENCES operator_principals(id),
    ADD CONSTRAINT realms_workspace_fk FOREIGN KEY (workspace_id) REFERENCES customer_workspaces(id),
    ADD CONSTRAINT realms_workspace_boundary UNIQUE (workspace_id, id);
CREATE INDEX realms_workspace_created_idx ON realms(workspace_id, created_at, id);

ALTER TABLE oauth_clients
    ADD COLUMN created_by_operator_id TEXT NULL REFERENCES operator_principals(id),
    ADD COLUMN workspace_id TEXT;
UPDATE oauth_clients c SET workspace_id = r.workspace_id
FROM realms r WHERE r.id = c.realm_id AND c.workspace_id IS NULL;
ALTER TABLE oauth_clients
    ALTER COLUMN workspace_id SET NOT NULL,
    ALTER COLUMN workspace_id SET DEFAULT 'wsp_legacy_platform',
    ADD CONSTRAINT oauth_clients_workspace_realm_fk
        FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id),
    ADD CONSTRAINT oauth_clients_workspace_boundary UNIQUE (workspace_id, realm_id, id);
CREATE INDEX oauth_clients_workspace_realm_created_idx
    ON oauth_clients(workspace_id, realm_id, created_at, id);

ALTER TABLE resource_servers
    ADD COLUMN created_by_operator_id TEXT NULL REFERENCES operator_principals(id),
    ADD COLUMN workspace_id TEXT;
UPDATE resource_servers s SET workspace_id = r.workspace_id
FROM realms r WHERE r.id = s.realm_id AND s.workspace_id IS NULL;
ALTER TABLE resource_servers
    ALTER COLUMN workspace_id SET NOT NULL,
    ALTER COLUMN workspace_id SET DEFAULT 'wsp_legacy_platform',
    ADD CONSTRAINT resource_servers_workspace_realm_fk
        FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id),
    ADD CONSTRAINT resource_servers_workspace_boundary UNIQUE (workspace_id, realm_id, id);
CREATE INDEX resource_servers_workspace_realm_created_idx
    ON resource_servers(workspace_id, realm_id, created_at, id);

ALTER TABLE scopes
    ADD COLUMN created_by_operator_id TEXT NULL REFERENCES operator_principals(id),
    ADD COLUMN workspace_id TEXT;
UPDATE scopes s SET workspace_id = r.workspace_id
FROM realms r WHERE r.id = s.realm_id AND s.workspace_id IS NULL;
ALTER TABLE scopes
    ALTER COLUMN workspace_id SET NOT NULL,
    ALTER COLUMN workspace_id SET DEFAULT 'wsp_legacy_platform',
    ADD CONSTRAINT scopes_workspace_realm_fk
        FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id),
    ADD CONSTRAINT scopes_workspace_resource_fk
        FOREIGN KEY (workspace_id, realm_id, resource_server_id)
        REFERENCES resource_servers(workspace_id, realm_id, id),
    ADD CONSTRAINT scopes_workspace_boundary UNIQUE (workspace_id, realm_id, id);
CREATE INDEX scopes_workspace_resource_created_idx
    ON scopes(workspace_id, realm_id, resource_server_id, created_at, id);

CREATE FUNCTION reject_management_ownership_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.created_by_operator_id IS DISTINCT FROM OLD.created_by_operator_id THEN
        RAISE EXCEPTION 'management ownership is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER realms_ownership_immutable BEFORE UPDATE ON realms
    FOR EACH ROW EXECUTE FUNCTION reject_management_ownership_mutation();
CREATE TRIGGER oauth_clients_ownership_immutable BEFORE UPDATE ON oauth_clients
    FOR EACH ROW EXECUTE FUNCTION reject_management_ownership_mutation();
CREATE TRIGGER resource_servers_ownership_immutable BEFORE UPDATE ON resource_servers
    FOR EACH ROW EXECUTE FUNCTION reject_management_ownership_mutation();
CREATE TRIGGER scopes_ownership_immutable BEFORE UPDATE ON scopes
    FOR EACH ROW EXECUTE FUNCTION reject_management_ownership_mutation();

CREATE TABLE management_access_grants (
    id TEXT PRIMARY KEY CHECK (id LIKE 'mag\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    target_type TEXT NOT NULL CHECK (target_type IN ('realm', 'client')),
    realm_id TEXT NOT NULL,
    client_id TEXT NULL,
    created_by_operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id),
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id),
    CHECK ((target_type = 'realm' AND client_id IS NULL)
        OR (target_type = 'client' AND client_id IS NOT NULL))
);
CREATE UNIQUE INDEX management_access_grants_active_exact_idx
    ON management_access_grants(operator_id, target_type, realm_id, COALESCE(client_id, ''))
    WHERE revoked_at IS NULL;
CREATE INDEX management_access_grants_active_operator_idx
    ON management_access_grants(operator_id, realm_id, client_id)
    WHERE revoked_at IS NULL;

CREATE TABLE management_access_grant_permissions (
    grant_id TEXT NOT NULL REFERENCES management_access_grants(id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES management_permissions(code),
    PRIMARY KEY (grant_id, permission_code)
);

CREATE TABLE pending_management_invitations (
    id TEXT PRIMARY KEY CHECK (id LIKE 'pmi\_%' ESCAPE '\'),
    normalized_email TEXT NOT NULL
        CHECK (normalized_email = lower(normalized_email)
            AND length(normalized_email) BETWEEN 3 AND 320
            AND normalized_email ~ '^[^[:space:]@]+@[^[:space:]@]+$'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id),
    target_type TEXT NOT NULL CHECK (target_type IN ('realm', 'client')),
    realm_id TEXT NOT NULL,
    client_id TEXT NULL,
    created_by_operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    send_count INTEGER NOT NULL DEFAULT 1 CHECK (send_count BETWEEN 1 AND 1000),
    revoked_at TIMESTAMPTZ NULL,
    activated_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id),
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id),
    CHECK ((target_type = 'realm' AND client_id IS NULL)
        OR (target_type = 'client' AND client_id IS NOT NULL)),
    CHECK (expires_at > created_at)
);
CREATE UNIQUE INDEX pending_management_invitations_active_exact_idx
    ON pending_management_invitations(normalized_email, target_type, realm_id, COALESCE(client_id, ''))
    WHERE revoked_at IS NULL AND activated_at IS NULL;
CREATE INDEX pending_management_invitations_active_email_idx
    ON pending_management_invitations(normalized_email, expires_at)
    WHERE revoked_at IS NULL AND activated_at IS NULL;

CREATE TABLE pending_management_invitation_permissions (
    invitation_id TEXT NOT NULL REFERENCES pending_management_invitations(id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES management_permissions(code),
    PRIMARY KEY (invitation_id, permission_code)
);
