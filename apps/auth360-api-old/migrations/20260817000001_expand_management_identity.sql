-- Expand phase, part 1 of 4: management identities, Tenants, and management authorization.
--
-- Auth360 is splitting one merged identity model into two deliberately separate planes. The
-- management plane administers Tenants and Realms; the application plane authenticates to
-- customer applications inside one Realm. This migration creates the management half.
--
-- Nothing here is read yet. `accounts`, `workspace_users`, `customer_workspaces`,
-- `workspace_groups`, and the Workspace authorization tables remain authoritative until the
-- backfill has run and the cutover gate has advanced. No published migration is modified.
--
-- Naming: every physical many-to-many table ends in `_mappings`. The previous mix of
-- `_assignments`, `_members`, and implicit join names meant a table name no longer told you
-- whether a row was an entity or an association.

-- ---------------------------------------------------------------------------
-- Management identity
-- ---------------------------------------------------------------------------

-- A management User is global to the deployment. It participates in any number of Tenants
-- through `tenant_user_mappings` and never holds a per-Tenant credential or profile, so a
-- User administering three Tenants still has one password and one session store.
CREATE TABLE users (
    id TEXT PRIMARY KEY CHECK (id LIKE 'usr\_%' ESCAPE '\'),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    -- `revision` guards ordinary optimistic concurrency. `security_revision` is separate and
    -- advances only on credential or lifecycle changes, because every existing session is
    -- validated against it: bumping it is how a password rotation or a disable ends sessions
    -- without having to find and delete their rows.
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    security_revision BIGINT NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);

CREATE TABLE user_identifiers (
    id TEXT PRIMARY KEY CHECK (id LIKE 'uid\_%' ESCAPE '\'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN ('email')),
    value TEXT NOT NULL CHECK (length(value) BETWEEN 3 AND 320),
    normalized_value TEXT NOT NULL CHECK (normalized_value = lower(normalized_value)),
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL
);

-- Management identifiers are unique across the deployment, unlike Realm identifiers which are
-- unique only within their Realm. Partial, so a disabled or unverified row does not squat an
-- address a legitimate User is trying to verify.
CREATE UNIQUE INDEX users_verified_identifier_key
    ON user_identifiers(kind, normalized_value)
    WHERE verified_at IS NOT NULL AND disabled_at IS NULL;

CREATE UNIQUE INDEX users_single_primary_identifier_key
    ON user_identifiers(user_id)
    WHERE is_primary AND disabled_at IS NULL;

CREATE INDEX user_identifiers_user_idx ON user_identifiers(user_id);

CREATE TABLE user_credentials (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ucr\_%' ESCAPE '\'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    -- An Argon2id encoding, peppered with the management credential key. A Realm credential is
    -- peppered with a different key, so this value cannot be tested against a Realm User.
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    -- Set for the bootstrap credential and for any administrator-performed reset. While true the
    -- User may only replace this credential and perform bounded recovery.
    rotation_required BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

-- One usable password per User. Superseded credentials are retained as revoked rows for
-- evidence rather than deleted.
CREATE UNIQUE INDEX user_credentials_single_active_key
    ON user_credentials(user_id)
    WHERE status = 'active' AND revoked_at IS NULL;

CREATE TABLE user_sessions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'uss\_%' ESCAPE '\'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    -- An HMAC of the handle, keyed and domain-separated by plane and purpose. The handle itself
    -- is returned to the client once and never stored, so this table leaks no usable credential.
    -- A Realm session handle digests to a different value and therefore matches nothing here.
    handle_verifier BYTEA NOT NULL CHECK (octet_length(handle_verifier) = 32),
    -- Required on every state-changing management request. Management authenticates a
    -- first-party browser console by cookie, so a cookie alone must not be sufficient.
    csrf_verifier BYTEA NOT NULL CHECK (octet_length(csrf_verifier) = 32),
    authentication_method TEXT NOT NULL CHECK (authentication_method IN ('password', 'bootstrap')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    -- Compared against `users.security_revision` on every resolve; a mismatch fails the session
    -- closed. This is what makes "disabling a User ends its sessions" true by construction.
    security_revision BIGINT NOT NULL,
    authorization_revision BIGINT NOT NULL,
    -- The Tenant this session is currently acting in. Selecting a different Tenant discards the
    -- previous Tenant's resolved authority rather than merging the two.
    selected_tenant_id TEXT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revocation_reason TEXT NULL CHECK (
        revocation_reason IS NULL
        OR revocation_reason IN ('logout', 'credential_change', 'lifecycle_change', 'administrative')
    ),
    CHECK ((revoked_at IS NULL) OR (revocation_reason IS NOT NULL))
);

CREATE UNIQUE INDEX user_sessions_handle_verifier_key ON user_sessions(handle_verifier);
CREATE INDEX user_sessions_user_idx ON user_sessions(user_id, expires_at DESC);

-- Throttle buckets. Both components are keyed digests: this table must not become a list of
-- addresses that attempted to sign in. Separate from the Realm attempts table on purpose, so a
-- Realm login flood cannot lock out management access for the same address.
CREATE TABLE user_auth_attempts (
    login_fingerprint BYTEA NOT NULL,
    source_fingerprint BYTEA NOT NULL,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts INTEGER NOT NULL DEFAULT 1 CHECK (attempts > 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY (login_fingerprint, source_fingerprint)
);

CREATE TABLE user_signup_attempts (
    login_fingerprint BYTEA NOT NULL,
    source_fingerprint BYTEA NOT NULL,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts INTEGER NOT NULL DEFAULT 1 CHECK (attempts > 0),
    blocked_until TIMESTAMPTZ NULL,
    PRIMARY KEY (login_fingerprint, source_fingerprint)
);

-- ---------------------------------------------------------------------------
-- Tenants
-- ---------------------------------------------------------------------------

CREATE TABLE tenants (
    id TEXT PRIMARY KEY CHECK (id LIKE 'tnt\_%' ESCAPE '\'),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (slug),
    CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);

-- Membership of a global management User in one Tenant.
--
-- This mapping owns participation and its lifecycle, and nothing else: no identifiers, no
-- credentials, no sessions. Putting credentials here was rejected because it would force a User
-- who manages several Tenants to maintain duplicate logins.
CREATE TABLE tenant_user_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'tum\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    -- Denormalised so a Tenant directory can list its members without joining a global table it
    -- may not be authorized to read in full.
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    membership_role TEXT NOT NULL CHECK (membership_role IN ('owner', 'member')),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    authorization_revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    -- One mapping per (Tenant, User). A second mapping would be a second membership with its own
    -- lifecycle, which is exactly the per-Tenant identity duplication this model removes.
    UNIQUE (tenant_id, user_id),
    -- Target of the composite foreign keys that keep Group membership and role mappings inside
    -- one Tenant.
    UNIQUE (tenant_id, user_id, id),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX tenant_user_mappings_user_idx ON tenant_user_mappings(user_id, status);

-- Ownership of one managed Realm by exactly one Tenant.
--
-- Kept as a mapping table rather than a `tenant_id` column on `realms` because Tenant ownership
-- belongs to the optional managed control plane: a standalone deployment's Realm has no row here
-- at all, and its schema must not require Tenant concepts.
CREATE TABLE tenant_realm_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'trm\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    created_by_user_id TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Exactly one owner per managed Realm. Ownership is immutable: there is no update path, so
    -- a Realm cannot be moved between Tenants by editing a row.
    UNIQUE (realm_id),
    UNIQUE (tenant_id, realm_id)
);

CREATE TABLE tenant_invitations (
    id TEXT PRIMARY KEY CHECK (id LIKE 'tin\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    normalized_email TEXT NOT NULL CHECK (normalized_email = lower(normalized_email)),
    email TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 320),
    intended_membership_role TEXT NOT NULL CHECK (intended_membership_role IN ('owner', 'member')),
    -- Only a digest of the one-time token, so a database read cannot activate an invitation.
    token_verifier BYTEA NOT NULL CHECK (octet_length(token_verifier) = 32),
    status TEXT NOT NULL CHECK (status IN ('pending', 'activated', 'expired', 'revoked')),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    activated_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    CHECK ((status = 'activated') = (activated_at IS NOT NULL)),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE UNIQUE INDEX tenant_invitations_token_verifier_key ON tenant_invitations(token_verifier);

-- One outstanding invitation per address per Tenant, so a resend rotates a secret rather than
-- accumulating independently activatable invitations.
CREATE UNIQUE INDEX tenant_invitations_pending_key
    ON tenant_invitations(tenant_id, normalized_email)
    WHERE status = 'pending';

CREATE TABLE pending_user_signups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'pus\_%' ESCAPE '\'),
    normalized_email TEXT NOT NULL CHECK (normalized_email = lower(normalized_email)),
    email TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 320),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    tenant_name TEXT NOT NULL CHECK (length(trim(tenant_name)) BETWEEN 1 AND 200),
    -- The credential is chosen at signup and hashed immediately; the plaintext never persists,
    -- not even for the unverified window.
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    token_verifier BYTEA NOT NULL CHECK (octet_length(token_verifier) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX pending_user_signups_token_verifier_key ON pending_user_signups(token_verifier);

-- One live pending signup per address. A resend replaces the secret on this row, which is what
-- makes an older verification link stop working.
CREATE UNIQUE INDEX pending_user_signups_live_key
    ON pending_user_signups(normalized_email)
    WHERE consumed_at IS NULL;

-- A management session's selected Tenant must be one the User is actually mapped to. Added after
-- `tenant_user_mappings` exists so the composite reference can be enforced structurally rather
-- than checked in application code.
ALTER TABLE user_sessions
    ADD CONSTRAINT user_sessions_selected_tenant_fkey
    FOREIGN KEY (selected_tenant_id, user_id)
    REFERENCES tenant_user_mappings(tenant_id, user_id) ON DELETE SET NULL;

-- ---------------------------------------------------------------------------
-- Management Groups
-- ---------------------------------------------------------------------------

-- A Tenant-owned management Group. Confers management authority only: a management Group can
-- never grant Client access or an application role. Those come from Realm Groups instead.
CREATE TABLE groups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'grp\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, slug),
    UNIQUE (tenant_id, id),
    CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);

-- Membership of a management User in a management Group.
--
-- The composite foreign key to `tenant_user_mappings` is the enforcement of "a Group member must
-- have a mapping to the Group's own Tenant". Expressing it structurally means adding a foreign
-- User is unrepresentable rather than merely rejected by a handler that might forget to check.
CREATE TABLE group_user_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'gum\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (group_id, user_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id)
        REFERENCES tenant_user_mappings(tenant_id, user_id) ON DELETE CASCADE
);

CREATE INDEX group_user_mappings_user_idx ON group_user_mappings(tenant_id, user_id);

-- ---------------------------------------------------------------------------
-- Management authorization: resource sets, roles, and role mappings
-- ---------------------------------------------------------------------------

-- A named collection of Tenant resources that a role mapping applies over. Targeting lives here
-- rather than on the mapping, so one mapping can cover several resources and the collection is
-- named and reviewable.
CREATE TABLE resource_sets (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rst\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    built_in BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- One resource, or one kind-wide selector, inside a resource set.
--
-- An `all_of_kind` selector covers resources created later, which is what makes a standing
-- "administer this Tenant" grant expressible — and means creating a Realm widens every existing
-- mapping over such a set. That is intended, and is why the console previews what a set resolves
-- to before a mapping is submitted.
CREATE TABLE resource_set_resource_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rsm\_%' ESCAPE '\'),
    resource_set_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    resource_kind TEXT NOT NULL CHECK (resource_kind IN ('tenant', 'realm', 'client', 'group')),
    selector TEXT NOT NULL CHECK (selector IN ('exact', 'all_of_kind')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    group_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, resource_set_id)
        REFERENCES resource_sets(tenant_id, id) ON DELETE CASCADE,
    -- Exactly the columns a selector needs and no others. Without this an `all_of_kind` row
    -- could carry a stale realm_id that a later query silently honoured.
    CHECK (
        (selector = 'all_of_kind' AND realm_id IS NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND resource_kind = 'tenant'
            AND realm_id IS NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND resource_kind = 'realm'
            AND realm_id IS NOT NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND resource_kind = 'client'
            AND realm_id IS NOT NULL AND client_id IS NOT NULL AND group_id IS NULL)
        OR (selector = 'exact' AND resource_kind = 'group'
            AND group_id IS NOT NULL AND realm_id IS NULL AND client_id IS NULL)
    ),
    -- A set names resources inside its own Tenant. Enforced through the Tenant Realm mapping so
    -- that a managed Realm owned by another Tenant cannot be named.
    FOREIGN KEY (tenant_id, realm_id)
        REFERENCES tenant_realm_mappings(tenant_id, realm_id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups(tenant_id, id) ON DELETE RESTRICT,
    -- A named Client must live in the named Realm. Combined with the Tenant/Realm reference
    -- above, that transitively confines a Client selector to the set's own Tenant without
    -- denormalising a tenant_id onto every Client.
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE RESTRICT
);

CREATE INDEX resource_set_resource_mappings_set_idx
    ON resource_set_resource_mappings(resource_set_id, resource_kind, selector);

-- Built-in roles are shared by every Tenant and immutable. A custom role names its owning
-- Tenant, so two Tenants may define the same code without colliding.
CREATE TABLE roles (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rol\_%' ESCAPE '\'),
    code TEXT NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,62}$'),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    -- Only a built-in role may resolve the platform resource, and only one of them does.
    permits_platform_scope BOOLEAN NOT NULL DEFAULT FALSE,
    built_in BOOLEAN NOT NULL DEFAULT FALSE,
    tenant_id TEXT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- A built-in role is deployment-wide and a custom role is always Tenant-owned. Allowing a
    -- Tenant-owned "built-in" role would let a customer define a role nothing may edit.
    CHECK (built_in = (tenant_id IS NULL)),
    CHECK (NOT permits_platform_scope OR built_in),
    UNIQUE (tenant_id, id),
    -- Target for the composite key on `user_role_mappings`, so that only a role which actually
    -- permits platform scope can carry a platform-scoped mapping.
    UNIQUE (id, permits_platform_scope)
);

CREATE UNIQUE INDEX roles_built_in_code_key ON roles(code) WHERE built_in;
CREATE UNIQUE INDEX roles_tenant_code_key ON roles(tenant_id, code) WHERE NOT built_in;

CREATE TABLE role_permission_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rpm\_%' ESCAPE '\'),
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    -- Constrained to the defined management vocabulary, so a role cannot be composed from an
    -- invented permission code that no authorization check would ever match.
    permission_code TEXT NOT NULL
        REFERENCES management_permission_definitions(code) ON DELETE RESTRICT,
    UNIQUE (role_id, permission_code)
);

-- A management role held by a management User over a set of resources.
--
-- Three shapes, mutually exclusive by CHECK:
--
--   * tenant — a Tenant-scoped mapping over a resource set. The ordinary case.
--   * standalone — a direct mapping over the one configured Realm, with no Tenant and no
--     resource set, which is what the standalone bootstrap administrator receives.
--   * platform — deployment-wide authority with no Tenant and no Realm, which is what a managed
--     bootstrap User receives. Bootstrap must not create a customer Tenant, so this authority
--     cannot be expressed as a Tenant-scoped mapping.
--
-- Keeping all three in one table means effective-permission resolution has one place to look for
-- a User's direct roles rather than three that could drift.
--
-- `platform_scoped` is a stored column rather than something derived from the role, because a
-- CHECK cannot read another table. The composite foreign key to `roles(id,
-- permits_platform_scope)` is what makes it truthful: a role that does not permit platform scope
-- cannot carry a platform-scoped mapping, so the flag cannot be set to escalate.
CREATE TABLE user_role_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'urm\_%' ESCAPE '\'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    platform_scoped BOOLEAN NOT NULL DEFAULT FALSE,
    tenant_id TEXT NULL,
    resource_set_id TEXT NULL,
    realm_id TEXT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_user_id TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Optional expiry for time-bounded authority migrated from legacy grants. A NULL value
    -- means the mapping never expires; resolution must check `expires_at > NOW()` when present.
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    CHECK (expires_at IS NULL OR expires_at > created_at),
    CHECK (
        (NOT platform_scoped
            AND tenant_id IS NOT NULL AND resource_set_id IS NOT NULL AND realm_id IS NULL)
        OR (NOT platform_scoped
            AND tenant_id IS NULL AND resource_set_id IS NULL AND realm_id IS NOT NULL)
        OR (platform_scoped
            AND tenant_id IS NULL AND resource_set_id IS NULL AND realm_id IS NULL)
    ),
    -- A tenant mapping requires an active mapping to the Tenant, and a resource set owned by
    -- that same Tenant. Both are composite, so neither can name another Tenant's rows.
    FOREIGN KEY (tenant_id, user_id)
        REFERENCES tenant_user_mappings(tenant_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, resource_set_id)
        REFERENCES resource_sets(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (role_id, platform_scoped)
        REFERENCES roles(id, permits_platform_scope) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX user_role_mappings_platform_key
    ON user_role_mappings(user_id, role_id)
    WHERE revoked_at IS NULL AND platform_scoped;

CREATE UNIQUE INDEX user_role_mappings_managed_key
    ON user_role_mappings(tenant_id, user_id, role_id, resource_set_id)
    WHERE revoked_at IS NULL AND tenant_id IS NOT NULL;

CREATE UNIQUE INDEX user_role_mappings_standalone_key
    ON user_role_mappings(user_id, role_id, realm_id)
    WHERE revoked_at IS NULL AND realm_id IS NOT NULL;

CREATE INDEX user_role_mappings_user_idx ON user_role_mappings(user_id) WHERE revoked_at IS NULL;

-- A management role held by a management Group. Every active member resolves it without an
-- individual mapping, which is the point: removing a member removes the authority.
CREATE TABLE group_role_mappings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'grm\_%' ESCAPE '\'),
    tenant_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    resource_set_id TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_user_id TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, resource_set_id)
        REFERENCES resource_sets(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX group_role_mappings_unique_key
    ON group_role_mappings(tenant_id, group_id, role_id, resource_set_id)
    WHERE revoked_at IS NULL;

CREATE INDEX group_role_mappings_group_idx ON group_role_mappings(group_id) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- Built-in role definitions
-- ---------------------------------------------------------------------------

-- Seeded here so authorization has roles to resolve before any backfill runs, and so the
-- standalone bootstrap path has a Realm-administrator role to map on a fresh database.
--
-- These compositions must stay identical to `BuiltInRole::permissions()` in the shared crate.
-- The permission codes are constrained by foreign key, so a typo fails this migration rather
-- than silently creating a role that grants nothing.
INSERT INTO roles (id, code, name, version, permits_platform_scope, built_in, tenant_id) VALUES
    ('rol_builtin_platform_operator', 'platform_operator', 'Platform Operator', 1, TRUE, TRUE, NULL),
    ('rol_builtin_tenant_owner', 'tenant_owner', 'Tenant Owner', 1, FALSE, TRUE, NULL),
    ('rol_builtin_realm_administrator', 'realm_administrator', 'Realm Administrator', 1, FALSE, TRUE, NULL),
    ('rol_builtin_security_administrator', 'security_administrator', 'Security Administrator', 1, FALSE, TRUE, NULL),
    ('rol_builtin_developer', 'developer', 'Developer', 1, FALSE, TRUE, NULL),
    ('rol_builtin_auditor', 'auditor', 'Auditor', 1, FALSE, TRUE, NULL);

-- The platform operator holds the entire management vocabulary.
INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT
    'rpm_po_' || replace(definition.code, ':', '_'),
    'rol_builtin_platform_operator',
    definition.code
FROM management_permission_definitions definition;

-- A Tenant owner holds everything except platform authority, so it can administer its own Tenant
-- completely and reach neither another Tenant nor the deployment.
INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT
    'rpm_to_' || replace(definition.code, ':', '_'),
    'rol_builtin_tenant_owner',
    definition.code
FROM management_permission_definitions definition
WHERE definition.code <> 'platform:write';

INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT 'rpm_ra_' || replace(code, ':', '_'), 'rol_builtin_realm_administrator', code
FROM (VALUES
    ('realm:read'), ('realm:write'),
    ('user:read'), ('user:write'), ('user_credentials:write'),
    ('user_session:read'), ('user_session:revoke'), ('user_session:revoke_all'),
    ('client:read'), ('client:write'),
    ('resource:read'), ('resource:write'),
    ('group:read'), ('group:write'),
    ('role:read'), ('role:write'),
    ('keys:read'), ('audit:read')
) AS permission(code);

INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT 'rpm_sa_' || replace(code, ':', '_'), 'rol_builtin_security_administrator', code
FROM (VALUES
    ('realm:read'),
    ('user:read'), ('user_credentials:write'),
    ('user_session:read'), ('user_session:revoke'), ('user_session:revoke_all'),
    ('role:read'), ('role:write'),
    ('session:read'), ('session:revoke'),
    ('audit:read'), ('keys:read'), ('keys:rotate')
) AS permission(code);

INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT 'rpm_dev_' || replace(code, ':', '_'), 'rol_builtin_developer', code
FROM (VALUES
    ('realm:read'), ('client:read'), ('client:write'), ('resource:read'), ('resource:write')
) AS permission(code);

INSERT INTO role_permission_mappings (id, role_id, permission_code)
SELECT 'rpm_aud_' || replace(code, ':', '_'), 'rol_builtin_auditor', code
FROM (VALUES
    ('realm:read'), ('user:read'), ('user_session:read'), ('client:read'),
    ('resource:read'), ('role:read'), ('group:read'), ('session:read'),
    ('audit:read'), ('keys:read')
) AS permission(code);
