-- Additive compatibility migration for the Account + Workspace User model.
-- Legacy Operator and Realm User storage remains readable until the later
-- cutover and cleanup migrations. No identity is merged by email text.

CREATE TABLE accounts (
    id TEXT PRIMARY KEY CHECK (id LIKE 'acc\_%' ESCAPE '\'),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled', 'claim_required')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    security_revision BIGINT NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    CHECK (
        (status = 'disabled' AND disabled_at IS NOT NULL)
        OR (status IN ('active', 'claim_required') AND disabled_at IS NULL)
    )
);

CREATE TABLE account_identifiers (
    id TEXT PRIMARY KEY CHECK (id LIKE 'aei\_%' ESCAPE '\'),
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL DEFAULT 'email' CHECK (kind = 'email'),
    value TEXT NOT NULL CHECK (value = trim(value) AND length(value) BETWEEN 3 AND 320),
    normalized_value TEXT NOT NULL
        CHECK (normalized_value = lower(normalized_value)
            AND length(normalized_value) BETWEEN 3 AND 320
            AND normalized_value ~ '^[^[:space:]@]+@[^[:space:]@]+$'),
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (account_id, id),
    CHECK (NOT is_primary OR (verified_at IS NOT NULL AND disabled_at IS NULL))
);
CREATE UNIQUE INDEX account_identifiers_verified_value_uq
    ON account_identifiers(kind, normalized_value)
    WHERE verified_at IS NOT NULL AND disabled_at IS NULL;
CREATE UNIQUE INDEX account_identifiers_primary_uq
    ON account_identifiers(account_id)
    WHERE is_primary AND disabled_at IS NULL;
CREATE INDEX account_identifiers_account_created_idx
    ON account_identifiers(account_id, created_at, id);

CREATE TABLE account_password_credentials (
    id TEXT PRIMARY KEY CHECK (id LIKE 'acd\_%' ESCAPE '\'),
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    CHECK (expires_at IS NULL OR expires_at > created_at),
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
CREATE UNIQUE INDEX account_password_credentials_one_active_uq
    ON account_password_credentials(account_id)
    WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX account_password_credentials_account_created_idx
    ON account_password_credentials(account_id, created_at DESC, id DESC);

CREATE TABLE account_auth_attempts (
    login_fingerprint BYTEA NOT NULL CHECK (octet_length(login_fingerprint) = 32),
    source_fingerprint BYTEA NOT NULL CHECK (octet_length(source_fingerprint) = 32),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY(login_fingerprint, source_fingerprint)
);

CREATE TABLE account_sessions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ase\_%' ESCAPE '\'),
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    handle_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(handle_verifier) = 32),
    authentication_method TEXT NOT NULL DEFAULT 'password'
        CHECK (authentication_method IN ('password', 'legacy_exchange')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    security_revision BIGINT NOT NULL CHECK (security_revision > 0),
    authorization_revision BIGINT NOT NULL CHECK (authorization_revision > 0),
    selected_workspace_id TEXT NULL,
    selected_workspace_user_id TEXT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revocation_reason TEXT NULL
        CHECK (revocation_reason IS NULL OR length(revocation_reason) BETWEEN 1 AND 64),
    CHECK (expires_at > authenticated_at),
    CHECK (last_activity_at >= authenticated_at AND last_activity_at <= expires_at),
    CHECK (
        (selected_workspace_id IS NULL AND selected_workspace_user_id IS NULL)
        OR (selected_workspace_id IS NOT NULL AND selected_workspace_user_id IS NOT NULL)
    ),
    CHECK (
        (revoked_at IS NULL AND revocation_reason IS NULL)
        OR (revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
    )
);
CREATE INDEX account_sessions_active_account_idx
    ON account_sessions(account_id, expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX account_sessions_resolution_idx
    ON account_sessions(handle_verifier, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE account_refresh_families (
    id TEXT PRIMARY KEY CHECK (id LIKE 'arf\_%' ESCAPE '\'),
    account_session_id TEXT NOT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE RESTRICT,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 32),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    CHECK (expires_at > created_at)
);

CREATE TABLE account_refresh_tokens (
    id TEXT PRIMARY KEY CHECK (id LIKE 'art\_%' ESCAPE '\'),
    family_id TEXT NOT NULL REFERENCES account_refresh_families(id) ON DELETE RESTRICT,
    token_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(token_verifier) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    replacement_id TEXT NULL REFERENCES account_refresh_tokens(id),
    CHECK (expires_at > created_at)
);
CREATE INDEX account_refresh_tokens_active_idx
    ON account_refresh_tokens(token_verifier, expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE workspace_users (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wusr\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    membership_role TEXT NOT NULL DEFAULT 'member' CHECK (membership_role IN ('owner', 'member')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    authorization_revision BIGINT NOT NULL DEFAULT 1 CHECK (authorization_revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (account_id, workspace_id),
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, id, account_id),
    CHECK (
        (status = 'active' AND disabled_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL)
    )
);
CREATE INDEX workspace_users_account_status_idx
    ON workspace_users(account_id, status, workspace_id);
CREATE INDEX workspace_users_workspace_created_idx
    ON workspace_users(workspace_id, created_at, id);

ALTER TABLE account_sessions
    ADD CONSTRAINT account_sessions_selected_workspace_user_fk
    FOREIGN KEY (selected_workspace_id, selected_workspace_user_id)
    REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

CREATE TABLE realm_user_subjects (
    subject_id TEXT PRIMARY KEY CHECK (subject_id LIKE 'usr\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL,
    realm_id TEXT NOT NULL,
    workspace_user_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (workspace_id, realm_id, subject_id),
    UNIQUE (workspace_id, realm_id, workspace_user_id),
    UNIQUE (workspace_id, realm_id, workspace_user_id, subject_id),
    FOREIGN KEY (workspace_id, realm_id)
        REFERENCES realms(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    CHECK (
        (status = 'active' AND disabled_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL)
    )
);
CREATE INDEX realm_user_subjects_user_idx
    ON realm_user_subjects(workspace_id, workspace_user_id, realm_id);

CREATE TABLE management_permission_definitions (
    code TEXT PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$'),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 300)
);

CREATE TABLE management_roles (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rol\_%' ESCAPE '\'),
    code TEXT NOT NULL UNIQUE CHECK (code ~ '^[a-z][a-z0-9_]{1,63}$'),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    permits_platform_scope BOOLEAN NOT NULL DEFAULT FALSE,
    built_in BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE management_role_permissions (
    role_id TEXT NOT NULL REFERENCES management_roles(id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES management_permission_definitions(code),
    PRIMARY KEY(role_id, permission_code)
);

CREATE TABLE workspace_user_role_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wra\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    workspace_user_id TEXT NOT NULL,
    role_id TEXT NOT NULL REFERENCES management_roles(id) ON DELETE RESTRICT,
    target_type TEXT NOT NULL CHECK (target_type IN ('platform', 'workspace', 'realm', 'client')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id)
        REFERENCES realms(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    CHECK (
        (target_type = 'platform' AND workspace_id = 'wsp_legacy_platform'
            AND realm_id IS NULL AND client_id IS NULL)
        OR (target_type = 'workspace' AND realm_id IS NULL AND client_id IS NULL)
        OR (target_type = 'realm' AND realm_id IS NOT NULL AND client_id IS NULL)
        OR (target_type = 'client' AND realm_id IS NOT NULL AND client_id IS NOT NULL)
    )
);
CREATE UNIQUE INDEX workspace_user_role_assignments_active_exact_uq
    ON workspace_user_role_assignments(
        workspace_user_id, role_id, target_type,
        COALESCE(realm_id, ''), COALESCE(client_id, '')
    ) WHERE revoked_at IS NULL;
CREATE INDEX workspace_user_role_assignments_active_user_idx
    ON workspace_user_role_assignments(workspace_id, workspace_user_id, realm_id, client_id)
    WHERE revoked_at IS NULL;

CREATE TABLE workspace_user_management_grants (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wmg\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    workspace_user_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('workspace', 'realm', 'client')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    created_by_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id)
        REFERENCES realms(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    CHECK (
        (target_type = 'workspace' AND realm_id IS NULL AND client_id IS NULL)
        OR (target_type = 'realm' AND realm_id IS NOT NULL AND client_id IS NULL)
        OR (target_type = 'client' AND realm_id IS NOT NULL AND client_id IS NOT NULL)
    ),
    CHECK (expires_at IS NULL OR expires_at > created_at)
);
CREATE UNIQUE INDEX workspace_user_management_grants_active_exact_uq
    ON workspace_user_management_grants(
        workspace_user_id, target_type, COALESCE(realm_id, ''), COALESCE(client_id, '')
    ) WHERE revoked_at IS NULL;

CREATE TABLE workspace_user_management_grant_permissions (
    grant_id TEXT NOT NULL REFERENCES workspace_user_management_grants(id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES management_permission_definitions(code),
    PRIMARY KEY (grant_id, permission_code)
);

CREATE TABLE workspace_membership_invitations (
    id TEXT PRIMARY KEY CHECK (id LIKE 'winv\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    normalized_email TEXT NOT NULL
        CHECK (normalized_email = lower(normalized_email)
            AND length(normalized_email) BETWEEN 3 AND 320
            AND normalized_email ~ '^[^[:space:]@]+@[^[:space:]@]+$'),
    intended_membership_role TEXT NOT NULL DEFAULT 'member'
        CHECK (intended_membership_role IN ('owner', 'member')),
    activation_verifier BYTEA NULL UNIQUE
        CHECK (activation_verifier IS NULL OR octet_length(activation_verifier) = 32),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'activated', 'expired', 'revoked')),
    created_by_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NOT NULL,
    activated_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    activated_workspace_user_id TEXT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    send_count INTEGER NOT NULL DEFAULT 1 CHECK (send_count BETWEEN 1 AND 1000),
    activated_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    legacy_invitation_id TEXT NULL UNIQUE REFERENCES pending_management_invitations(id),
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, activated_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    CHECK (activation_verifier IS NOT NULL OR legacy_invitation_id IS NOT NULL),
    CHECK (expires_at > created_at),
    CHECK (
        (status = 'pending' AND activated_at IS NULL AND revoked_at IS NULL)
        OR (status = 'activated' AND activated_at IS NOT NULL AND revoked_at IS NULL)
        OR (status = 'expired' AND activated_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
CREATE INDEX workspace_membership_invitations_active_email_idx
    ON workspace_membership_invitations(workspace_id, normalized_email)
    WHERE status = 'pending';
CREATE INDEX workspace_membership_invitations_email_expiry_idx
    ON workspace_membership_invitations(normalized_email, expires_at)
    WHERE status = 'pending';

CREATE TABLE workspace_invitation_role_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wir\_%' ESCAPE '\'),
    invitation_id TEXT NOT NULL REFERENCES workspace_membership_invitations(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    role_id TEXT NOT NULL REFERENCES management_roles(id) ON DELETE RESTRICT,
    target_type TEXT NOT NULL CHECK (target_type IN ('workspace', 'realm', 'client')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    FOREIGN KEY (workspace_id, invitation_id)
        REFERENCES workspace_membership_invitations(workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, realm_id)
        REFERENCES realms(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    CHECK (
        (target_type = 'workspace' AND realm_id IS NULL AND client_id IS NULL)
        OR (target_type = 'realm' AND realm_id IS NOT NULL AND client_id IS NULL)
        OR (target_type = 'client' AND realm_id IS NOT NULL AND client_id IS NOT NULL)
    ),
    UNIQUE NULLS NOT DISTINCT (invitation_id, role_id, target_type, realm_id, client_id)
);

CREATE TABLE workspace_invitation_management_grants (
    id TEXT PRIMARY KEY CHECK (id LIKE 'wig\_%' ESCAPE '\'),
    invitation_id TEXT NOT NULL REFERENCES workspace_membership_invitations(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    target_type TEXT NOT NULL CHECK (target_type IN ('workspace', 'realm', 'client')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    FOREIGN KEY (workspace_id, invitation_id)
        REFERENCES workspace_membership_invitations(workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, realm_id)
        REFERENCES realms(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    CHECK (
        (target_type = 'workspace' AND realm_id IS NULL AND client_id IS NULL)
        OR (target_type = 'realm' AND realm_id IS NOT NULL AND client_id IS NULL)
        OR (target_type = 'client' AND realm_id IS NOT NULL AND client_id IS NOT NULL)
    )
);

CREATE TABLE workspace_invitation_management_grant_permissions (
    grant_id TEXT NOT NULL REFERENCES workspace_invitation_management_grants(id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES management_permission_definitions(code),
    PRIMARY KEY (grant_id, permission_code)
);

CREATE TABLE client_user_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cua\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    workspace_user_id TEXT NOT NULL,
    realm_subject_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    assignment_revision BIGINT NOT NULL DEFAULT 1 CHECK (assignment_revision > 0),
    metadata JSONB NULL CHECK (metadata IS NULL OR jsonb_typeof(metadata) = 'object'),
    created_by_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, workspace_user_id, realm_subject_id)
        REFERENCES realm_user_subjects(workspace_id, realm_id, workspace_user_id, subject_id)
        ON DELETE RESTRICT,
    UNIQUE (workspace_id, client_id, workspace_user_id),
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
CREATE INDEX client_user_assignments_active_client_idx
    ON client_user_assignments(workspace_id, realm_id, client_id, created_at, id)
    WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX client_user_assignments_active_user_idx
    ON client_user_assignments(workspace_id, workspace_user_id, client_id)
    WHERE status = 'active' AND revoked_at IS NULL;

CREATE TABLE pending_account_signups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'pas\_%' ESCAPE '\'),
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
    legacy_signup_id TEXT NULL UNIQUE REFERENCES pending_operator_signups(id),
    CHECK (expires_at > created_at)
);
CREATE INDEX pending_account_signups_active_expiry_idx
    ON pending_account_signups(expires_at) WHERE consumed_at IS NULL;

CREATE TABLE account_signup_attempts (
    login_fingerprint BYTEA NOT NULL CHECK (octet_length(login_fingerprint) = 32),
    source_fingerprint BYTEA NOT NULL CHECK (octet_length(source_fingerprint) = 32),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY (login_fingerprint, source_fingerprint)
);

CREATE TABLE legacy_operator_account_mappings (
    operator_id TEXT PRIMARY KEY REFERENCES operator_principals(id) ON DELETE RESTRICT,
    account_id TEXT NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE RESTRICT,
    migrated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE legacy_operator_workspace_user_mappings (
    operator_id TEXT NOT NULL REFERENCES operator_principals(id) ON DELETE RESTRICT,
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    workspace_user_id TEXT NOT NULL UNIQUE REFERENCES workspace_users(id) ON DELETE RESTRICT,
    migrated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (operator_id, workspace_id),
    FOREIGN KEY (workspace_id, workspace_user_id, account_id)
        REFERENCES workspace_users(workspace_id, id, account_id) ON DELETE RESTRICT
);

CREATE TABLE legacy_realm_user_identity_mappings (
    realm_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    workspace_user_id TEXT NOT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    realm_subject_id TEXT NOT NULL REFERENCES realm_user_subjects(subject_id) ON DELETE RESTRICT,
    proof_state TEXT NOT NULL DEFAULT 'claim_required' CHECK (proof_state = 'claim_required'),
    migrated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, principal_id),
    UNIQUE (realm_subject_id),
    FOREIGN KEY (realm_id, principal_id)
        REFERENCES principals(realm_id, id) ON DELETE RESTRICT
);

CREATE TABLE unified_identity_migration_reports (
    metric TEXT PRIMARY KEY CHECK (metric ~ '^[a-z][a-z0-9_]{2,63}$'),
    bounded_count BIGINT NOT NULL CHECK (bounded_count >= 0),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE operator_credentials
    ADD COLUMN account_credential_id TEXT NULL UNIQUE
        REFERENCES account_password_credentials(id) ON DELETE RESTRICT;

ALTER TABLE customer_workspace_memberships
    ADD COLUMN workspace_user_id TEXT NULL UNIQUE
        REFERENCES workspace_users(id) ON DELETE RESTRICT;

ALTER TABLE operator_role_assignments
    ADD COLUMN workspace_user_role_assignment_id TEXT NULL UNIQUE
        REFERENCES workspace_user_role_assignments(id) ON DELETE RESTRICT;

ALTER TABLE realms
    ADD COLUMN created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT realms_unified_creator_workspace_fk
        FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE oauth_clients
    ADD COLUMN created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT oauth_clients_unified_creator_workspace_fk
        FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE resource_servers
    ADD COLUMN created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT resource_servers_unified_creator_workspace_fk
        FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE scopes
    ADD COLUMN created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT scopes_unified_creator_workspace_fk
        FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE management_access_grants
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_management_grant_id TEXT NULL UNIQUE
        REFERENCES workspace_user_management_grants(id) ON DELETE RESTRICT,
    ADD CONSTRAINT management_access_grants_unified_user_workspace_fk
        FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    ADD CONSTRAINT management_access_grants_unified_creator_workspace_fk
        FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE pending_management_invitations
    ADD COLUMN created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN created_by_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_membership_invitation_id TEXT NULL UNIQUE
        REFERENCES workspace_membership_invitations(id) ON DELETE RESTRICT,
    ADD CONSTRAINT pending_management_invitations_unified_creator_workspace_fk
        FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE pending_operator_signups
    ADD COLUMN pending_account_signup_id TEXT NULL UNIQUE
        REFERENCES pending_account_signups(id) ON DELETE RESTRICT;

ALTER TABLE operator_sessions
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN account_session_id TEXT NULL UNIQUE REFERENCES account_sessions(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT;

ALTER TABLE console_bff_sessions
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN account_session_id TEXT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    ADD COLUMN selected_workspace_id TEXT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    ADD COLUMN selected_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT console_bff_selected_workspace_user_fk
        FOREIGN KEY (selected_workspace_id, selected_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE oauth_authorization_interactions
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN account_session_id TEXT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT;

ALTER TABLE oauth_authorization_codes
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN account_session_id TEXT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT;

ALTER TABLE operator_access_tokens
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN account_session_id TEXT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT;

ALTER TABLE operator_refresh_families
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN account_session_id TEXT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    ADD COLUMN account_refresh_family_id TEXT NULL UNIQUE
        REFERENCES account_refresh_families(id) ON DELETE RESTRICT;

ALTER TABLE operator_refresh_tokens
    ADD COLUMN account_refresh_token_id TEXT NULL UNIQUE
        REFERENCES account_refresh_tokens(id) ON DELETE RESTRICT;

ALTER TABLE principals
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD COLUMN realm_subject_id TEXT NULL UNIQUE REFERENCES realm_user_subjects(subject_id) ON DELETE RESTRICT;

ALTER TABLE user_identifiers
    ADD COLUMN account_identifier_id TEXT NULL REFERENCES account_identifiers(id) ON DELETE RESTRICT;

ALTER TABLE user_password_credentials
    ADD COLUMN account_credential_id TEXT NULL UNIQUE
        REFERENCES account_password_credentials(id) ON DELETE RESTRICT;

ALTER TABLE user_sessions
    ADD COLUMN account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD COLUMN realm_subject_id TEXT NULL REFERENCES realm_user_subjects(subject_id) ON DELETE RESTRICT;

ALTER TABLE audit_events
    ADD COLUMN workspace_id TEXT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    ADD COLUMN actor_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    ADD COLUMN actor_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    ADD COLUMN actor_realm_subject_id TEXT NULL REFERENCES realm_user_subjects(subject_id) ON DELETE RESTRICT;

CREATE TABLE audit_event_legacy_identity_provenance (
    audit_event_id TEXT PRIMARY KEY REFERENCES audit_events(id) ON DELETE RESTRICT,
    legacy_operator_id TEXT NULL REFERENCES operator_principals(id) ON DELETE RESTRICT,
    legacy_realm_user_id TEXT NULL REFERENCES principals(id) ON DELETE RESTRICT,
    account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    realm_subject_id TEXT NULL REFERENCES realm_user_subjects(subject_id) ON DELETE RESTRICT,
    migrated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (legacy_operator_id IS NOT NULL OR legacy_realm_user_id IS NOT NULL)
);

CREATE TABLE unified_audit_events (
    id TEXT PRIMARY KEY CHECK (id LIKE 'uae\_%' ESCAPE '\'),
    workspace_id TEXT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    realm_id TEXT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    client_id TEXT NULL REFERENCES oauth_clients(id) ON DELETE RESTRICT,
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 100),
    object_type TEXT NOT NULL CHECK (length(object_type) BETWEEN 1 AND 64),
    object_id TEXT NOT NULL CHECK (length(object_id) BETWEEN 1 AND 128),
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'deny')),
    actor_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    actor_account_session_id TEXT NULL REFERENCES account_sessions(id) ON DELETE RESTRICT,
    actor_workspace_user_id TEXT NULL REFERENCES workspace_users(id) ON DELETE RESTRICT,
    authorization_revision BIGINT NULL CHECK (authorization_revision IS NULL OR authorization_revision > 0),
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB CHECK (jsonb_typeof(metadata) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (workspace_id IS NOT NULL OR realm_id IS NOT NULL OR actor_account_id IS NOT NULL)
);
CREATE INDEX unified_audit_events_workspace_occurred_idx
    ON unified_audit_events(workspace_id, occurred_at DESC, id DESC);
CREATE INDEX unified_audit_events_actor_occurred_idx
    ON unified_audit_events(actor_account_id, occurred_at DESC, id DESC)
    WHERE actor_account_id IS NOT NULL;

CREATE FUNCTION reject_unified_audit_event_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'unified audit events are append-only';
END;
$$;
CREATE TRIGGER unified_audit_events_append_only
    BEFORE UPDATE OR DELETE ON unified_audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_unified_audit_event_mutation();

CREATE FUNCTION canonical_management_permission_code(legacy_code TEXT)
RETURNS TEXT IMMUTABLE STRICT LANGUAGE SQL AS $$
    SELECT CASE
        WHEN legacy_code = 'platform_manage' THEN 'platform:write'
        WHEN legacy_code LIKE '%\_revoke\_all' ESCAPE '\'
            THEN regexp_replace(legacy_code, '_revoke_all$', ':revoke_all')
        WHEN legacy_code LIKE '%\_revoke' ESCAPE '\'
            THEN regexp_replace(legacy_code, '_revoke$', ':revoke')
        WHEN legacy_code LIKE '%\_rotate' ESCAPE '\'
            THEN regexp_replace(legacy_code, '_rotate$', ':rotate')
        WHEN legacy_code LIKE '%\_manage' ESCAPE '\'
            THEN regexp_replace(legacy_code, '_manage$', ':write')
        WHEN legacy_code LIKE '%\_read' ESCAPE '\'
            THEN regexp_replace(legacy_code, '_read$', ':read')
        ELSE NULL
    END
$$;

CREATE FUNCTION backfill_unified_identity()
RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO accounts(
        id, display_name, status, revision, security_revision,
        created_at, updated_at, disabled_at
    )
    SELECT
        'acc_migrated_' || substring(operator.id FROM 5),
        operator.display_name,
        operator.status,
        operator.revision,
        1,
        operator.created_at,
        operator.updated_at,
        CASE WHEN operator.status = 'disabled' THEN operator.updated_at ELSE NULL END
    FROM operator_principals operator
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO legacy_operator_account_mappings(operator_id, account_id)
    SELECT operator.id, 'acc_migrated_' || substring(operator.id FROM 5)
    FROM operator_principals operator
    ON CONFLICT (operator_id) DO NOTHING;

    INSERT INTO account_identifiers(
        id, account_id, value, normalized_value, is_primary,
        verified_at, created_at, updated_at
    )
    SELECT
        'aei_migrated_' || substring(md5(identifier.id) FROM 1 FOR 24),
        mapping.account_id,
        identifier.normalized_email,
        identifier.normalized_email,
        TRUE,
        identifier.verified_at,
        identifier.created_at,
        identifier.created_at
    FROM operator_email_identifiers identifier
    JOIN legacy_operator_account_mappings mapping
      ON mapping.operator_id = identifier.operator_id
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO account_password_credentials(
        id, account_id, password_hash, status, created_at, updated_at,
        expires_at, revoked_at, last_used_at
    )
    SELECT
        'acd_migrated_' || substring(md5(credential.id) FROM 1 FOR 24),
        mapping.account_id,
        credential.password_hash,
        CASE
            WHEN credential.status = 'active' AND credential.revoked_at IS NULL THEN 'active'
            ELSE 'revoked'
        END,
        credential.created_at,
        credential.created_at,
        credential.expires_at,
        CASE
            WHEN credential.status = 'active' AND credential.revoked_at IS NULL THEN NULL
            ELSE COALESCE(credential.revoked_at, credential.created_at)
        END,
        credential.last_used_at
    FROM operator_credentials credential
    JOIN legacy_operator_account_mappings mapping
      ON mapping.operator_id = credential.operator_id
    ON CONFLICT (id) DO NOTHING;

    UPDATE operator_credentials credential
    SET account_credential_id = unified.id
    FROM account_password_credentials unified
    WHERE unified.id = 'acd_migrated_' || substring(md5(credential.id) FROM 1 FOR 24)
      AND credential.account_credential_id IS NULL;

    WITH operator_workspace_targets AS (
        SELECT membership.operator_id, membership.workspace_id
        FROM customer_workspace_memberships membership
        UNION
        SELECT assignment.operator_id,
               COALESCE(realm.workspace_id, 'wsp_legacy_platform')
        FROM operator_role_assignments assignment
        LEFT JOIN realms realm ON realm.id = assignment.realm_id
        UNION
        SELECT legacy_grant.operator_id, legacy_grant.workspace_id
        FROM management_access_grants legacy_grant
        UNION
        SELECT legacy_grant.created_by_operator_id, legacy_grant.workspace_id
        FROM management_access_grants legacy_grant
        UNION
        SELECT invitation.created_by_operator_id, invitation.workspace_id
        FROM pending_management_invitations invitation
        UNION
        SELECT realm.created_by_operator_id, realm.workspace_id
        FROM realms realm WHERE realm.created_by_operator_id IS NOT NULL
        UNION
        SELECT client.created_by_operator_id, client.workspace_id
        FROM oauth_clients client WHERE client.created_by_operator_id IS NOT NULL
        UNION
        SELECT resource.created_by_operator_id, resource.workspace_id
        FROM resource_servers resource WHERE resource.created_by_operator_id IS NOT NULL
        UNION
        SELECT scope.created_by_operator_id, scope.workspace_id
        FROM scopes scope WHERE scope.created_by_operator_id IS NOT NULL
        UNION
        SELECT session.operator_id, realm.workspace_id
        FROM operator_sessions session
        JOIN realms realm ON realm.id = session.realm_id
        UNION
        SELECT operator.id, 'wsp_legacy_platform'
        FROM operator_principals operator
        WHERE NOT EXISTS (
            SELECT 1 FROM customer_workspace_memberships membership
            WHERE membership.operator_id = operator.id
        )
    )
    INSERT INTO workspace_users(
        id, workspace_id, account_id, display_name, membership_role,
        status, revision, authorization_revision, created_at, updated_at, disabled_at
    )
    SELECT
        'wusr_migrated_' || substring(md5(
            target.operator_id || ':' || target.workspace_id
        ) FROM 1 FOR 24),
        target.workspace_id,
        mapping.account_id,
        operator.display_name,
        CASE WHEN membership.role = 'owner' AND membership.revoked_at IS NULL
            THEN 'owner' ELSE 'member' END,
        CASE
            WHEN operator.status = 'disabled' OR membership.revoked_at IS NOT NULL
                THEN 'disabled'
            ELSE 'active'
        END,
        operator.revision,
        (SELECT revision FROM authorization_state WHERE singleton = TRUE),
        COALESCE(membership.created_at, operator.created_at),
        operator.updated_at,
        CASE
            WHEN operator.status = 'disabled' OR membership.revoked_at IS NOT NULL
                THEN COALESCE(membership.revoked_at, operator.updated_at)
            ELSE NULL
        END
    FROM operator_workspace_targets target
    JOIN operator_principals operator ON operator.id = target.operator_id
    JOIN legacy_operator_account_mappings mapping ON mapping.operator_id = operator.id
    LEFT JOIN customer_workspace_memberships membership
      ON membership.operator_id = target.operator_id
     AND membership.workspace_id = target.workspace_id
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO legacy_operator_workspace_user_mappings(
        operator_id, workspace_id, account_id, workspace_user_id
    )
    SELECT
        account_mapping.operator_id,
        workspace_user.workspace_id,
        account_mapping.account_id,
        workspace_user.id
    FROM legacy_operator_account_mappings account_mapping
    JOIN workspace_users workspace_user
      ON workspace_user.account_id = account_mapping.account_id
    ON CONFLICT (operator_id, workspace_id) DO NOTHING;

    UPDATE customer_workspace_memberships membership
    SET workspace_user_id = mapping.workspace_user_id
    FROM legacy_operator_workspace_user_mappings mapping
    WHERE mapping.operator_id = membership.operator_id
      AND mapping.workspace_id = membership.workspace_id
      AND membership.workspace_user_id IS NULL;

    INSERT INTO accounts(
        id, display_name, status, revision, security_revision,
        created_at, updated_at
    )
    SELECT
        'acc_claim_' || substring(md5(principal.id) FROM 1 FOR 24),
        legacy_user.display_name,
        'claim_required',
        principal.revision,
        principal.security_revision,
        principal.created_at,
        principal.updated_at
    FROM principals principal
    JOIN users legacy_user ON legacy_user.principal_id = principal.id
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO workspace_users(
        id, workspace_id, account_id, display_name, membership_role,
        status, revision, authorization_revision, created_at, updated_at, disabled_at
    )
    SELECT
        'wusr_claim_' || substring(md5(principal.id) FROM 1 FOR 24),
        realm.workspace_id,
        'acc_claim_' || substring(md5(principal.id) FROM 1 FOR 24),
        legacy_user.display_name,
        'member',
        principal.status,
        principal.revision,
        1,
        principal.created_at,
        principal.updated_at,
        principal.disabled_at
    FROM principals principal
    JOIN users legacy_user ON legacy_user.principal_id = principal.id
    JOIN realms realm ON realm.id = principal.realm_id
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO realm_user_subjects(
        subject_id, workspace_id, realm_id, workspace_user_id,
        status, revision, created_at, updated_at, disabled_at
    )
    SELECT
        principal.id,
        realm.workspace_id,
        principal.realm_id,
        'wusr_claim_' || substring(md5(principal.id) FROM 1 FOR 24),
        principal.status,
        principal.revision,
        principal.created_at,
        principal.updated_at,
        principal.disabled_at
    FROM principals principal
    JOIN realms realm ON realm.id = principal.realm_id
    ON CONFLICT (subject_id) DO NOTHING;

    INSERT INTO legacy_realm_user_identity_mappings(
        realm_id, principal_id, account_id, workspace_user_id, realm_subject_id
    )
    SELECT
        principal.realm_id,
        principal.id,
        'acc_claim_' || substring(md5(principal.id) FROM 1 FOR 24),
        'wusr_claim_' || substring(md5(principal.id) FROM 1 FOR 24),
        principal.id
    FROM principals principal
    ON CONFLICT (realm_id, principal_id) DO NOTHING;

    INSERT INTO account_identifiers(
        id, account_id, value, normalized_value, is_primary,
        verified_at, created_at, updated_at, disabled_at
    )
    SELECT
        'aei_claim_' || substring(md5(identifier.id) FROM 1 FOR 24),
        mapping.account_id,
        identifier.value,
        identifier.normalized_value,
        FALSE,
        NULL,
        identifier.created_at,
        identifier.updated_at,
        identifier.disabled_at
    FROM user_identifiers identifier
    JOIN legacy_realm_user_identity_mappings mapping
      ON mapping.realm_id = identifier.realm_id
     AND mapping.principal_id = identifier.principal_id
    ON CONFLICT (id) DO NOTHING;

    UPDATE user_identifiers identifier
    SET account_identifier_id = unified.id
    FROM account_identifiers unified
    WHERE unified.id = 'aei_claim_' || substring(md5(identifier.id) FROM 1 FOR 24)
      AND identifier.account_identifier_id IS NULL;

    INSERT INTO account_password_credentials(
        id, account_id, password_hash, status, created_at, updated_at,
        revoked_at, last_used_at
    )
    SELECT
        'acd_claim_' || substring(md5(credential.id) FROM 1 FOR 24),
        mapping.account_id,
        credential.password_hash,
        CASE
            WHEN credential.status = 'active' AND principal.status = 'active' THEN 'active'
            ELSE 'revoked'
        END,
        credential.created_at,
        credential.updated_at,
        CASE
            WHEN credential.status = 'active' AND principal.status = 'active' THEN NULL
            ELSE COALESCE(credential.revoked_at, principal.disabled_at, credential.updated_at)
        END,
        credential.last_used_at
    FROM user_password_credentials credential
    JOIN principals principal
      ON principal.realm_id = credential.realm_id
     AND principal.id = credential.principal_id
    JOIN legacy_realm_user_identity_mappings mapping
      ON mapping.realm_id = credential.realm_id
     AND mapping.principal_id = credential.principal_id
    ON CONFLICT (id) DO NOTHING;

    UPDATE user_password_credentials credential
    SET account_credential_id = unified.id
    FROM account_password_credentials unified
    WHERE unified.id = 'acd_claim_' || substring(md5(credential.id) FROM 1 FOR 24)
      AND credential.account_credential_id IS NULL;

    UPDATE principals principal
    SET account_id = mapping.account_id,
        workspace_user_id = mapping.workspace_user_id,
        realm_subject_id = mapping.realm_subject_id
    FROM legacy_realm_user_identity_mappings mapping
    WHERE mapping.realm_id = principal.realm_id
      AND mapping.principal_id = principal.id
      AND principal.account_id IS NULL;

    INSERT INTO management_permission_definitions(code, description)
    SELECT canonical_management_permission_code(permission.code), permission.description
    FROM management_permissions permission
    WHERE canonical_management_permission_code(permission.code) IS NOT NULL
    ON CONFLICT (code) DO UPDATE SET description = EXCLUDED.description;

    INSERT INTO management_roles(
        id, code, name, version, permits_platform_scope, built_in
    )
    SELECT id, code, name, version, permits_platform_scope, built_in
    FROM operator_roles
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO management_roles(
        id, code, name, version, permits_platform_scope, built_in
    ) VALUES (
        'rol_workspace_owner', 'workspace_owner', 'Workspace Owner', 1, FALSE, TRUE
    ) ON CONFLICT (id) DO NOTHING;

    INSERT INTO management_role_permissions(role_id, permission_code)
    SELECT legacy.role_id, canonical_management_permission_code(legacy.permission_code)
    FROM operator_role_permissions legacy
    WHERE canonical_management_permission_code(legacy.permission_code) IS NOT NULL
    ON CONFLICT DO NOTHING;

    INSERT INTO management_role_permissions(role_id, permission_code)
    SELECT 'rol_workspace_owner', code
    FROM management_permission_definitions
    WHERE code <> 'platform:write'
    ON CONFLICT DO NOTHING;

    INSERT INTO workspace_user_role_assignments(
        id, workspace_id, workspace_user_id, role_id, target_type,
        realm_id, client_id, revision, created_at, revoked_at
    )
    SELECT
        'wra_migrated_' || substring(md5(assignment.id) FROM 1 FOR 24),
        COALESCE(realm.workspace_id, 'wsp_legacy_platform'),
        workspace_mapping.workspace_user_id,
        assignment.role_id,
        CASE WHEN assignment.realm_id IS NULL THEN 'platform' ELSE 'realm' END,
        assignment.realm_id,
        NULL,
        1,
        assignment.created_at,
        assignment.revoked_at
    FROM operator_role_assignments assignment
    LEFT JOIN realms realm ON realm.id = assignment.realm_id
    JOIN legacy_operator_workspace_user_mappings workspace_mapping
      ON workspace_mapping.operator_id = assignment.operator_id
     AND workspace_mapping.workspace_id = COALESCE(realm.workspace_id, 'wsp_legacy_platform')
    ON CONFLICT (id) DO NOTHING;

    UPDATE operator_role_assignments legacy
    SET workspace_user_role_assignment_id = unified.id
    FROM workspace_user_role_assignments unified
    WHERE unified.id = 'wra_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.workspace_user_role_assignment_id IS NULL;

    INSERT INTO workspace_user_management_grants(
        id, workspace_id, workspace_user_id, target_type, realm_id, client_id,
        created_by_account_id, created_by_workspace_user_id,
        revision, created_at, updated_at, revoked_at
    )
    SELECT
        'wmg_migrated_' || substring(md5(legacy_grant.id) FROM 1 FOR 24),
        legacy_grant.workspace_id,
        recipient.workspace_user_id,
        legacy_grant.target_type,
        legacy_grant.realm_id,
        legacy_grant.client_id,
        creator.account_id,
        creator.workspace_user_id,
        1,
        legacy_grant.created_at,
        legacy_grant.updated_at,
        legacy_grant.revoked_at
    FROM management_access_grants legacy_grant
    JOIN legacy_operator_workspace_user_mappings recipient
      ON recipient.operator_id = legacy_grant.operator_id
     AND recipient.workspace_id = legacy_grant.workspace_id
    JOIN legacy_operator_workspace_user_mappings creator
      ON creator.operator_id = legacy_grant.created_by_operator_id
     AND creator.workspace_id = legacy_grant.workspace_id
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO workspace_user_management_grant_permissions(grant_id, permission_code)
    SELECT
        'wmg_migrated_' || substring(md5(permission.grant_id) FROM 1 FOR 24),
        canonical_management_permission_code(permission.permission_code)
    FROM management_access_grant_permissions permission
    WHERE canonical_management_permission_code(permission.permission_code) IS NOT NULL
    ON CONFLICT DO NOTHING;

    UPDATE management_access_grants legacy
    SET workspace_user_id = recipient.workspace_user_id,
        created_by_account_id = creator.account_id,
        created_by_workspace_user_id = creator.workspace_user_id,
        workspace_user_management_grant_id = unified.id
    FROM legacy_operator_workspace_user_mappings recipient,
         legacy_operator_workspace_user_mappings creator,
         workspace_user_management_grants unified
    WHERE recipient.operator_id = legacy.operator_id
      AND recipient.workspace_id = legacy.workspace_id
      AND creator.operator_id = legacy.created_by_operator_id
      AND creator.workspace_id = legacy.workspace_id
      AND unified.id = 'wmg_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.workspace_user_management_grant_id IS NULL;

    INSERT INTO workspace_membership_invitations(
        id, workspace_id, normalized_email, intended_membership_role,
        activation_verifier, status,
        created_by_account_id, created_by_workspace_user_id,
        activated_account_id, activated_workspace_user_id,
        revision, created_at, updated_at, expires_at, last_sent_at, send_count,
        activated_at, revoked_at, legacy_invitation_id
    )
    SELECT
        'winv_migrated_' || substring(md5(invitation.id) FROM 1 FOR 24),
        invitation.workspace_id,
        invitation.normalized_email,
        'member',
        NULL,
        CASE
            WHEN invitation.revoked_at IS NOT NULL THEN 'revoked'
            WHEN invitation.activated_at IS NOT NULL THEN 'activated'
            WHEN invitation.expires_at <= NOW() THEN 'expired'
            ELSE 'pending'
        END,
        creator.account_id,
        creator.workspace_user_id,
        recipient_account.account_id,
        recipient_user.workspace_user_id,
        1,
        invitation.created_at,
        invitation.updated_at,
        invitation.expires_at,
        invitation.last_sent_at,
        invitation.send_count,
        invitation.activated_at,
        invitation.revoked_at,
        invitation.id
    FROM pending_management_invitations invitation
    JOIN legacy_operator_workspace_user_mappings creator
      ON creator.operator_id = invitation.created_by_operator_id
     AND creator.workspace_id = invitation.workspace_id
    LEFT JOIN operator_email_identifiers recipient_email
      ON recipient_email.normalized_email = invitation.normalized_email
    LEFT JOIN legacy_operator_account_mappings recipient_account
      ON recipient_account.operator_id = recipient_email.operator_id
    LEFT JOIN legacy_operator_workspace_user_mappings recipient_user
      ON recipient_user.operator_id = recipient_email.operator_id
     AND recipient_user.workspace_id = invitation.workspace_id
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO workspace_invitation_management_grants(
        id, invitation_id, workspace_id, target_type, realm_id, client_id
    )
    SELECT
        'wig_migrated_' || substring(md5(invitation.id) FROM 1 FOR 24),
        'winv_migrated_' || substring(md5(invitation.id) FROM 1 FOR 24),
        invitation.workspace_id,
        invitation.target_type,
        invitation.realm_id,
        invitation.client_id
    FROM pending_management_invitations invitation
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO workspace_invitation_management_grant_permissions(grant_id, permission_code)
    SELECT
        'wig_migrated_' || substring(md5(permission.invitation_id) FROM 1 FOR 24),
        canonical_management_permission_code(permission.permission_code)
    FROM pending_management_invitation_permissions permission
    WHERE canonical_management_permission_code(permission.permission_code) IS NOT NULL
    ON CONFLICT DO NOTHING;

    UPDATE pending_management_invitations legacy
    SET created_by_account_id = creator.account_id,
        created_by_workspace_user_id = creator.workspace_user_id,
        workspace_membership_invitation_id = unified.id
    FROM legacy_operator_workspace_user_mappings creator,
         workspace_membership_invitations unified
    WHERE creator.operator_id = legacy.created_by_operator_id
      AND creator.workspace_id = legacy.workspace_id
      AND unified.id = 'winv_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.workspace_membership_invitation_id IS NULL;

    INSERT INTO pending_account_signups(
        id, normalized_email, display_name, workspace_name, password_hash,
        verification_verifier, expires_at, consumed_at, created_at, updated_at,
        last_sent_at, resend_count, legacy_signup_id
    )
    SELECT
        'pas_migrated_' || substring(md5(signup.id) FROM 1 FOR 24),
        signup.normalized_email,
        signup.display_name,
        signup.workspace_name,
        signup.password_hash,
        signup.verification_verifier,
        signup.expires_at,
        signup.consumed_at,
        signup.created_at,
        signup.updated_at,
        signup.last_sent_at,
        signup.resend_count,
        signup.id
    FROM pending_operator_signups signup
    ON CONFLICT (id) DO NOTHING;

    UPDATE pending_operator_signups legacy
    SET pending_account_signup_id = unified.id
    FROM pending_account_signups unified
    WHERE unified.id = 'pas_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.pending_account_signup_id IS NULL;

    UPDATE realms object
    SET created_by_account_id = creator.account_id,
        created_by_workspace_user_id = creator.workspace_user_id
    FROM legacy_operator_workspace_user_mappings creator
    WHERE creator.operator_id = object.created_by_operator_id
      AND creator.workspace_id = object.workspace_id
      AND object.created_by_workspace_user_id IS NULL;

    UPDATE oauth_clients object
    SET created_by_account_id = creator.account_id,
        created_by_workspace_user_id = creator.workspace_user_id
    FROM legacy_operator_workspace_user_mappings creator
    WHERE creator.operator_id = object.created_by_operator_id
      AND creator.workspace_id = object.workspace_id
      AND object.created_by_workspace_user_id IS NULL;

    UPDATE resource_servers object
    SET created_by_account_id = creator.account_id,
        created_by_workspace_user_id = creator.workspace_user_id
    FROM legacy_operator_workspace_user_mappings creator
    WHERE creator.operator_id = object.created_by_operator_id
      AND creator.workspace_id = object.workspace_id
      AND object.created_by_workspace_user_id IS NULL;

    UPDATE scopes object
    SET created_by_account_id = creator.account_id,
        created_by_workspace_user_id = creator.workspace_user_id
    FROM legacy_operator_workspace_user_mappings creator
    WHERE creator.operator_id = object.created_by_operator_id
      AND creator.workspace_id = object.workspace_id
      AND object.created_by_workspace_user_id IS NULL;

    INSERT INTO account_sessions(
        id, account_id, handle_verifier, authentication_method,
        revision, security_revision, authorization_revision,
        selected_workspace_id, selected_workspace_user_id,
        authenticated_at, last_activity_at, expires_at, revoked_at, revocation_reason
    )
    SELECT
        'ase_migrated_' || substring(md5(session.id) FROM 1 FOR 24),
        account_mapping.account_id,
        session.session_verifier,
        'legacy_exchange',
        session.revision,
        account.security_revision,
        session.authorization_revision,
        realm.workspace_id,
        workspace_mapping.workspace_user_id,
        session.created_at,
        session.created_at,
        session.expires_at,
        session.revoked_at,
        CASE WHEN session.revoked_at IS NULL THEN NULL ELSE 'legacy_revoked' END
    FROM operator_sessions session
    JOIN legacy_operator_account_mappings account_mapping
      ON account_mapping.operator_id = session.operator_id
    JOIN accounts account ON account.id = account_mapping.account_id
    JOIN realms realm ON realm.id = session.realm_id
    JOIN legacy_operator_workspace_user_mappings workspace_mapping
      ON workspace_mapping.operator_id = session.operator_id
     AND workspace_mapping.workspace_id = realm.workspace_id
    ON CONFLICT (id) DO NOTHING;

    UPDATE operator_sessions legacy
    SET account_id = account_mapping.account_id,
        account_session_id = unified.id,
        workspace_user_id = workspace_mapping.workspace_user_id
    FROM legacy_operator_account_mappings account_mapping,
         account_sessions unified,
         realms realm,
         legacy_operator_workspace_user_mappings workspace_mapping
    WHERE account_mapping.operator_id = legacy.operator_id
      AND unified.id = 'ase_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND realm.id = legacy.realm_id
      AND workspace_mapping.operator_id = legacy.operator_id
      AND workspace_mapping.workspace_id = realm.workspace_id
      AND legacy.account_session_id IS NULL;

    UPDATE console_bff_sessions legacy
    SET account_id = session.account_id,
        account_session_id = session.account_session_id,
        selected_workspace_id = realm.workspace_id,
        selected_workspace_user_id = session.workspace_user_id
    FROM operator_sessions session, realms realm
    WHERE session.id = legacy.operator_session_id
      AND realm.id = legacy.realm_id
      AND legacy.account_session_id IS NULL;

    UPDATE oauth_authorization_interactions legacy
    SET account_id = session.account_id,
        account_session_id = session.account_session_id,
        workspace_user_id = session.workspace_user_id
    FROM operator_sessions session
    WHERE session.id = legacy.session_id
      AND legacy.account_session_id IS NULL;

    UPDATE oauth_authorization_codes legacy
    SET account_id = session.account_id,
        account_session_id = session.account_session_id,
        workspace_user_id = session.workspace_user_id
    FROM operator_sessions session
    WHERE session.id = legacy.session_id
      AND legacy.account_session_id IS NULL;

    UPDATE operator_access_tokens legacy
    SET account_id = session.account_id,
        account_session_id = session.account_session_id,
        workspace_user_id = session.workspace_user_id
    FROM operator_sessions session
    WHERE session.id = legacy.session_id
      AND legacy.account_session_id IS NULL;

    INSERT INTO account_refresh_families(
        id, account_session_id, account_id, client_id, scopes,
        created_at, expires_at, revoked_at
    )
    SELECT
        'arf_migrated_' || substring(md5(family.id) FROM 1 FOR 24),
        session.account_session_id,
        session.account_id,
        family.client_id,
        family.scopes,
        family.created_at,
        family.expires_at,
        family.revoked_at
    FROM operator_refresh_families family
    JOIN operator_sessions session ON session.id = family.session_id
    WHERE session.account_session_id IS NOT NULL
    ON CONFLICT (id) DO NOTHING;

    UPDATE operator_refresh_families legacy
    SET account_id = session.account_id,
        account_session_id = session.account_session_id,
        account_refresh_family_id = unified.id
    FROM operator_sessions session, account_refresh_families unified
    WHERE session.id = legacy.session_id
      AND unified.id = 'arf_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.account_refresh_family_id IS NULL;

    INSERT INTO account_refresh_tokens(
        id, family_id, token_verifier, created_at, expires_at, consumed_at
    )
    SELECT
        'art_migrated_' || substring(md5(token.id) FROM 1 FOR 24),
        'arf_migrated_' || substring(md5(token.family_id) FROM 1 FOR 24),
        token.token_verifier,
        token.created_at,
        token.expires_at,
        token.consumed_at
    FROM operator_refresh_tokens token
    ON CONFLICT (id) DO NOTHING;

    UPDATE account_refresh_tokens unified
    SET replacement_id = 'art_migrated_' || substring(md5(legacy.replacement_id) FROM 1 FOR 24)
    FROM operator_refresh_tokens legacy
    WHERE unified.id = 'art_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.replacement_id IS NOT NULL
      AND unified.replacement_id IS NULL;

    UPDATE operator_refresh_tokens legacy
    SET account_refresh_token_id = unified.id
    FROM account_refresh_tokens unified
    WHERE unified.id = 'art_migrated_' || substring(md5(legacy.id) FROM 1 FOR 24)
      AND legacy.account_refresh_token_id IS NULL;

    UPDATE user_sessions legacy
    SET account_id = mapping.account_id,
        workspace_user_id = mapping.workspace_user_id,
        realm_subject_id = mapping.realm_subject_id
    FROM legacy_realm_user_identity_mappings mapping
    WHERE mapping.realm_id = legacy.realm_id
      AND mapping.principal_id = legacy.principal_id
      AND legacy.account_id IS NULL;

    INSERT INTO unified_identity_migration_reports(metric, bounded_count)
    VALUES
        ('operator_accounts', (SELECT COUNT(*) FROM legacy_operator_account_mappings)),
        ('operator_workspace_users', (SELECT COUNT(*) FROM legacy_operator_workspace_user_mappings)),
        ('claim_required_realm_user_accounts', (SELECT COUNT(*) FROM legacy_realm_user_identity_mappings)),
        ('realm_subjects', (SELECT COUNT(*) FROM realm_user_subjects)),
        ('migrated_role_assignments', (
            SELECT COUNT(*) FROM workspace_user_role_assignments WHERE id LIKE 'wra_migrated\_%' ESCAPE '\'
        )),
        ('migrated_direct_grants', (
            SELECT COUNT(*) FROM workspace_user_management_grants WHERE id LIKE 'wmg_migrated\_%' ESCAPE '\'
        )),
        ('duplicate_email_text_groups', (
            SELECT COUNT(*) FROM (
                SELECT normalized_email FROM (
                    SELECT normalized_email FROM operator_email_identifiers
                    UNION ALL
                    SELECT normalized_value AS normalized_email FROM user_identifiers
                ) identity_emails
                GROUP BY normalized_email HAVING COUNT(*) > 1
            ) collisions
        ))
    ON CONFLICT (metric) DO UPDATE
    SET bounded_count = EXCLUDED.bounded_count,
        recorded_at = NOW();
END;
$$;

-- Run the idempotent backfill twice in the migration transaction. The second
-- pass is intentional: deterministic identifiers, conflict handling, and
-- nullable compatibility updates must make a deployment retry a no-op.
SELECT backfill_unified_identity();
SELECT backfill_unified_identity();

ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only;

UPDATE audit_events event
SET workspace_id = realm.workspace_id
FROM realms realm
WHERE realm.id = event.realm_id;

UPDATE audit_events event
SET actor_account_id = account_mapping.account_id,
    actor_workspace_user_id = workspace_mapping.workspace_user_id
FROM realms realm,
     legacy_operator_account_mappings account_mapping,
     legacy_operator_workspace_user_mappings workspace_mapping
WHERE realm.id = event.realm_id
  AND account_mapping.operator_id = event.actor_operator_id
  AND workspace_mapping.operator_id = event.actor_operator_id
  AND workspace_mapping.workspace_id = realm.workspace_id;

UPDATE audit_events event
SET actor_account_id = COALESCE(event.actor_account_id, realm_user_mapping.account_id),
    actor_workspace_user_id = COALESCE(
        event.actor_workspace_user_id,
        realm_user_mapping.workspace_user_id
    ),
    actor_realm_subject_id = realm_user_mapping.realm_subject_id
FROM user_sessions legacy_session
JOIN legacy_realm_user_identity_mappings realm_user_mapping
  ON realm_user_mapping.realm_id = legacy_session.realm_id
 AND realm_user_mapping.principal_id = legacy_session.principal_id
WHERE event.object_id = legacy_session.id
  AND event.object_type IN ('user_session', 'session');

ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only;

INSERT INTO audit_event_legacy_identity_provenance(
    audit_event_id, legacy_operator_id, legacy_realm_user_id,
    account_id, workspace_user_id, realm_subject_id
)
SELECT
    event.id,
    event.actor_operator_id,
    legacy_session.principal_id,
    event.actor_account_id,
    event.actor_workspace_user_id,
    event.actor_realm_subject_id
FROM audit_events event
LEFT JOIN user_sessions legacy_session
  ON event.object_id = legacy_session.id
 AND event.object_type IN ('user_session', 'session')
WHERE event.actor_operator_id IS NOT NULL OR legacy_session.principal_id IS NOT NULL
ON CONFLICT (audit_event_id) DO NOTHING;

INSERT INTO unified_identity_migration_reports(metric, bounded_count)
VALUES
    ('backfill_retry_runs', 2),
    ('migrated_account_sessions', (
        SELECT COUNT(*) FROM account_sessions WHERE authentication_method = 'legacy_exchange'
    )),
    ('migrated_audit_attributions', (
        SELECT COUNT(*) FROM audit_event_legacy_identity_provenance
    ))
ON CONFLICT (metric) DO UPDATE
SET bounded_count = EXCLUDED.bounded_count,
    recorded_at = NOW();

CREATE FUNCTION validate_workspace_user_role_scope()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE role_allows_platform BOOLEAN;
BEGIN
    SELECT permits_platform_scope INTO role_allows_platform
    FROM management_roles WHERE id = NEW.role_id;

    IF NEW.target_type = 'platform' AND NOT role_allows_platform THEN
        RAISE EXCEPTION 'role does not permit platform scope' USING ERRCODE = '23514';
    END IF;
    IF NEW.target_type <> 'platform' AND role_allows_platform THEN
        RAISE EXCEPTION 'platform role requires platform scope' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER workspace_user_role_scope
    BEFORE INSERT OR UPDATE ON workspace_user_role_assignments
    FOR EACH ROW EXECUTE FUNCTION validate_workspace_user_role_scope();

UPDATE authorization_state
SET revision = revision + 1,
    updated_at = NOW()
WHERE singleton = TRUE;
