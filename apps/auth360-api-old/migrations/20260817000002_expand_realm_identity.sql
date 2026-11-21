-- Expand phase, part 2 of 4: Realm-local application identity and application authorization.
--
-- A Realm User belongs to exactly one Realm and owns its identifiers, credentials, sessions, and
-- lifecycle there. The same email registered in two Realms produces two unrelated Users, and a
-- credential valid in one Realm is invalid in every other.
--
-- The previous model had no such identity: `realm_user_subjects` was a credential-free subject
-- pointing at a `workspace_users` row, so a management identity was doing double duty as an
-- application identity. Nothing here references `users`, `tenants`, or `tenant_user_mappings` as
-- an identity. The one management reference is `created_by_user_id`, which attributes an
-- administrative action to the administrator who performed it and confers nothing.
--
-- Realm isolation is enforced with composite foreign keys throughout, so a cross-Realm reference
-- is unrepresentable rather than rejected by a handler that might forget to check.

-- ---------------------------------------------------------------------------
-- Realm Users
-- ---------------------------------------------------------------------------

CREATE TABLE realm_users (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rusr\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    -- `claim_required` is the state a migrated Realm subject lands in. Those subjects never had
    -- an independent credential, so the User exists and is addressable but cannot authenticate at
    -- all until a verified recovery flow establishes one. Any credential presented before then
    -- fails exactly as an invalid one would.
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'claim_required')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    security_revision BIGINT NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    CHECK ((status = 'disabled') = (disabled_at IS NOT NULL)),
    -- Target for every composite foreign key below. This single constraint is what makes Realm
    -- isolation structural: a satellite row must carry the same realm_id as its User.
    UNIQUE (realm_id, id)
);

CREATE INDEX realm_users_realm_idx ON realm_users(realm_id, status);

CREATE TABLE realm_user_identifiers (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ruid\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('email', 'username')),
    value TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 320),
    normalized_value TEXT NOT NULL CHECK (normalized_value = lower(normalized_value)),
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

-- Uniqueness is per Realm, not per deployment — the defining difference from management
-- identifiers. `ada@example.com` may identify a different person in every Realm.
CREATE UNIQUE INDEX realm_user_identifiers_realm_value_key
    ON realm_user_identifiers(realm_id, kind, normalized_value)
    WHERE disabled_at IS NULL;

CREATE UNIQUE INDEX realm_user_identifiers_single_primary_key
    ON realm_user_identifiers(realm_id, realm_user_id)
    WHERE is_primary AND disabled_at IS NULL;

CREATE INDEX realm_user_identifiers_user_idx ON realm_user_identifiers(realm_id, realm_user_id);

CREATE TABLE realm_user_credentials (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rucr\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    -- Peppered with the Realm credential key, which is not the management key. A management
    -- credential hash therefore cannot be verified here and vice versa.
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX realm_user_credentials_single_active_key
    ON realm_user_credentials(realm_id, realm_user_id)
    WHERE status = 'active' AND revoked_at IS NULL;

CREATE TABLE realm_user_sessions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'russ\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    -- Digested under the application plane label, so a management session handle with identical
    -- bytes produces a different verifier and matches nothing in this table.
    handle_verifier BYTEA NOT NULL CHECK (octet_length(handle_verifier) = 32),
    authentication_method TEXT NOT NULL CHECK (authentication_method IN ('password')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    security_revision BIGINT NOT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revocation_reason TEXT NULL CHECK (
        revocation_reason IS NULL
        OR revocation_reason IN ('logout', 'credential_change', 'lifecycle_change', 'administrative')
    ),
    CHECK ((revoked_at IS NULL) OR (revocation_reason IS NOT NULL)),
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX realm_user_sessions_handle_verifier_key ON realm_user_sessions(handle_verifier);
CREATE INDEX realm_user_sessions_user_idx
    ON realm_user_sessions(realm_id, realm_user_id, expires_at DESC);

-- Realm attempts are bucketed per Realm as well as per identifier digest, so flooding one
-- Realm's login does not throttle the same address in another Realm.
CREATE TABLE realm_user_auth_attempts (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    login_fingerprint BYTEA NOT NULL,
    source_fingerprint BYTEA NOT NULL,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts INTEGER NOT NULL DEFAULT 1 CHECK (attempts > 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY (realm_id, login_fingerprint, source_fingerprint)
);

-- Credential recovery, including the verified claim of a migrated `claim_required` User.
CREATE TABLE realm_credential_recoveries (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rcv\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    token_verifier BYTEA NOT NULL CHECK (octet_length(token_verifier) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX realm_credential_recoveries_token_key
    ON realm_credential_recoveries(token_verifier);

-- One live recovery per User, so a resend rotates the secret rather than leaving several links
-- independently usable.
CREATE UNIQUE INDEX realm_credential_recoveries_live_key
    ON realm_credential_recoveries(realm_id, realm_user_id)
    WHERE consumed_at IS NULL;

-- ---------------------------------------------------------------------------
-- Realm Groups
-- ---------------------------------------------------------------------------

CREATE TABLE realm_groups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rgrp\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    -- The management administrator who created it. Attribution only: this does not make the
    -- Group's authority management authority.
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (realm_id, slug),
    UNIQUE (realm_id, id),
    CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);

-- Both sides of the membership are keyed on the same realm_id, so a Realm User from another
-- Realm cannot be added: the pair of composite keys makes it structurally impossible.
CREATE TABLE realm_group_user_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rgum\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_group_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_group_id, realm_user_id),
    FOREIGN KEY (realm_id, realm_group_id) REFERENCES realm_groups(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE INDEX realm_group_user_mappings_user_idx
    ON realm_group_user_mappings(realm_id, realm_user_id);

-- ---------------------------------------------------------------------------
-- Client access
-- ---------------------------------------------------------------------------

-- Direct Client access held by a Realm User.
--
-- Note what is absent compared with the retired `client_user_assignments`: no workspace_id, no
-- workspace_user_id, and no realm_subject_id. Access is a relationship between a Client and a
-- Realm User in the same Realm, with no management identity in the path.
CREATE TABLE client_user_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cum\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    metadata JSONB NULL,
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX client_user_mappings_active_key
    ON client_user_mappings(realm_id, client_id, realm_user_id)
    WHERE revoked_at IS NULL;

CREATE INDEX client_user_mappings_user_idx ON client_user_mappings(realm_id, realm_user_id);

-- Client access held by a Realm Group and inherited by its active members.
--
-- Kept distinct from the direct mapping because revocation differs: a User with both appears
-- twice in an access listing, and revoking the direct row must not be presented as removing
-- access the Group still confers.
CREATE TABLE client_group_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cgm\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    realm_group_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    metadata JSONB NULL,
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_group_id) REFERENCES realm_groups(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX client_group_mappings_active_key
    ON client_group_mappings(realm_id, client_id, realm_group_id)
    WHERE revoked_at IS NULL;

CREATE INDEX client_group_mappings_group_idx ON client_group_mappings(realm_id, realm_group_id);

-- Replaces `client_allowed_scopes`, renamed to the `_mappings` rule. Same relationship, and the
-- name now says it is an association rather than an entity.
CREATE TABLE client_scope_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'csm\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, client_id, scope_id),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, scope_id) REFERENCES scopes(realm_id, id) ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Application roles and permissions
-- ---------------------------------------------------------------------------

-- Realm-defined application permissions.
--
-- `realm_permissions_not_management_vocabulary` reserves the Auth360 management vocabulary: an
-- application permission may not be spelled like a management one. Combined with
-- `RealmPermissionCode` refusing the same codes at the contract boundary, a management permission
-- cannot become part of an application role or a token claim by any route.
--
-- The reserved set is a literal list rather than a foreign key to
-- `management_permission_definitions`, because a CHECK cannot read another table and the
-- alternative — an exclusion constraint or trigger — would be far less reviewable. The
-- correspondence is asserted by a test rather than left to inspection.
CREATE TABLE realm_permissions (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    code TEXT NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$'),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, code),
    CONSTRAINT realm_permissions_not_management_vocabulary CHECK (
        code NOT IN (
            'platform:write',
            'realm:read', 'realm:write',
            'user:read', 'user:write', 'user_credentials:write',
            'user_session:read', 'user_session:revoke', 'user_session:revoke_all',
            'agent:read', 'agent:write',
            'service:read', 'service:write',
            'workload:read', 'workload:write',
            'client:read', 'client:write',
            'group:read', 'group:write',
            'resource:read', 'resource:write',
            'role:read', 'role:write',
            'grant:read', 'grant:write',
            'policy:read', 'policy:write',
            'relationship:read', 'relationship:write',
            'delegation:read', 'delegation:write', 'delegation:revoke',
            'approval:read', 'approval:write',
            'session:read', 'session:revoke',
            'audit:read',
            'authorization_decision:read',
            'keys:read', 'keys:rotate',
            'connection:read', 'connection:write'
        )
    )
);

CREATE TABLE realm_roles (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rrol\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    code TEXT NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,62}$'),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, code),
    UNIQUE (realm_id, id)
);

-- A Realm role is composed only from permissions defined in its own Realm. The composite key
-- makes borrowing another Realm's permission unrepresentable.
CREATE TABLE realm_role_permission_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rrpm\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_role_id TEXT NOT NULL,
    permission_code TEXT NOT NULL,
    UNIQUE (realm_role_id, permission_code),
    FOREIGN KEY (realm_id, realm_role_id) REFERENCES realm_roles(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, permission_code)
        REFERENCES realm_permissions(realm_id, code) ON DELETE RESTRICT
);

CREATE TABLE realm_user_role_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rurm\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    realm_role_id TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_role_id) REFERENCES realm_roles(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX realm_user_role_mappings_active_key
    ON realm_user_role_mappings(realm_id, realm_user_id, realm_role_id)
    WHERE revoked_at IS NULL;

CREATE TABLE realm_group_role_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rgrm\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    realm_group_id TEXT NOT NULL,
    realm_role_id TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, realm_group_id) REFERENCES realm_groups(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_role_id) REFERENCES realm_roles(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX realm_group_role_mappings_active_key
    ON realm_group_role_mappings(realm_id, realm_group_id, realm_role_id)
    WHERE revoked_at IS NULL;
