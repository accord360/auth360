-- Resource sets: a named, Workspace-owned collection of resource bindings that a role assignment
-- targets, replacing the single `target_type`/`realm_id`/`client_id` triple on an assignment.
--
-- This migration is additive and changes no read path. `workspace_user_role_assignments` keeps its
-- single-target columns and they remain authoritative; `resource_set_id` is nullable and unused
-- until effective-permission parity is verified. The columns are dropped in a later migration.

CREATE TABLE workspace_resource_sets (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rsc\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    built_in BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, name),
    UNIQUE (workspace_id, id)
);

CREATE TABLE workspace_resource_set_bindings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rsb\_%' ESCAPE '\'),
    resource_set_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('workspace', 'realm', 'client', 'group')),
    selector TEXT NOT NULL CHECK (selector IN ('exact', 'all')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    group_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (workspace_id, resource_set_id)
        REFERENCES workspace_resource_sets(workspace_id, id) ON DELETE CASCADE,
    -- Exactly the columns a selector needs, and no others. Without this an 'all' binding could
    -- carry a stale realm_id that a later query silently honoured.
    CHECK (
        (selector = 'all' AND realm_id IS NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND target_type = 'realm'
            AND realm_id IS NOT NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND target_type = 'client'
            AND realm_id IS NOT NULL AND client_id IS NOT NULL AND group_id IS NULL)
        OR (selector = 'exact' AND target_type = 'group'
            AND group_id IS NOT NULL AND realm_id IS NULL AND client_id IS NULL)
    ),
    -- A binding names a resource inside its own Workspace. Composite keys make a foreign
    -- reference unrepresentable rather than merely rejected.
    FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, group_id)
        REFERENCES workspace_groups(workspace_id, id) ON DELETE RESTRICT
);

CREATE INDEX workspace_resource_set_bindings_set_idx
    ON workspace_resource_set_bindings(resource_set_id, target_type, selector);

-- Nullable and unread for now: the single-target columns stay authoritative until parity holds.
ALTER TABLE workspace_user_role_assignments
    ADD COLUMN resource_set_id TEXT NULL,
    ADD CONSTRAINT workspace_user_role_assignments_resource_set_fkey
        FOREIGN KEY (workspace_id, resource_set_id)
            REFERENCES workspace_resource_sets(workspace_id, id) ON DELETE RESTRICT;

-- Roles granted to a Group. Mirrors the User table so both resolve through the same set.
CREATE TABLE workspace_group_role_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'gra\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    group_id TEXT NOT NULL,
    role_id TEXT NOT NULL REFERENCES management_roles(id) ON DELETE RESTRICT,
    resource_set_id TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, group_id)
        REFERENCES workspace_groups(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, resource_set_id)
        REFERENCES workspace_resource_sets(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX workspace_group_role_assignments_active_uq
    ON workspace_group_role_assignments(group_id, role_id, resource_set_id)
    WHERE revoked_at IS NULL;
CREATE INDEX workspace_group_role_assignments_group_idx
    ON workspace_group_role_assignments(workspace_id, group_id)
    WHERE revoked_at IS NULL;

-- Custom roles are Workspace-owned; built-in roles keep workspace_id NULL. The global unique code
-- is replaced by uniqueness within an owner so two Workspaces may both define "billing_admin".
ALTER TABLE management_roles
    ADD COLUMN workspace_id TEXT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT;

ALTER TABLE management_roles DROP CONSTRAINT management_roles_code_key;

CREATE UNIQUE INDEX management_roles_builtin_code_uq
    ON management_roles(code) WHERE workspace_id IS NULL;
CREATE UNIQUE INDEX management_roles_workspace_code_uq
    ON management_roles(workspace_id, code) WHERE workspace_id IS NOT NULL;

-- A custom role is never built-in, and a built-in role is never Workspace-owned.
ALTER TABLE management_roles
    ADD CONSTRAINT management_roles_ownership_ck
        CHECK ((built_in AND workspace_id IS NULL) OR (NOT built_in));

-- Two built-in roles the catalog lacks. The seven existing roles are unchanged: client_admin and
-- group_admin are the only administration scopes not already expressible.
INSERT INTO management_roles(id, code, name, permits_platform_scope, built_in) VALUES
    ('rol_client_administrator', 'client_admin', 'Client administrator', FALSE, TRUE),
    ('rol_group_administrator', 'group_admin', 'Group administrator', FALSE, TRUE)
ON CONFLICT (id) DO NOTHING;

INSERT INTO management_role_permissions(role_id, permission_code) VALUES
    ('rol_client_administrator', 'client:read'),
    ('rol_client_administrator', 'client:write'),
    ('rol_client_administrator', 'realm:read'),
    ('rol_client_administrator', 'resource:read'),
    -- A Client administrator sees who holds access, but administering Groups is group_admin's job.
    ('rol_client_administrator', 'group:read'),
    ('rol_client_administrator', 'user:read'),
    ('rol_group_administrator', 'group:read'),
    ('rol_group_administrator', 'group:write'),
    -- Managing membership requires naming Workspace Users, which is a read, not a write.
    ('rol_group_administrator', 'user:read'),
    ('rol_group_administrator', 'realm:read'),
    ('rol_group_administrator', 'client:read')
ON CONFLICT (role_id, permission_code) DO NOTHING;

-- One Workspace-wide built-in set per Workspace, the target every existing 'workspace' assignment
-- backfills onto. Bindings are 'all' so the set widens as Realms, Clients, and Groups are created.
INSERT INTO workspace_resource_sets(id, workspace_id, name, description, built_in)
SELECT 'rsc_all_' || substr(md5(w.id), 1, 24), w.id, 'Entire workspace',
       'Every realm, client, and group in this workspace, including ones created later.', TRUE
FROM customer_workspaces w
ON CONFLICT (workspace_id, name) DO NOTHING;

INSERT INTO workspace_resource_set_bindings(
    id, resource_set_id, workspace_id, target_type, selector)
SELECT 'rsb_' || substr(md5(s.id || kind.target_type), 1, 26), s.id, s.workspace_id,
       kind.target_type, 'all'
FROM workspace_resource_sets s
CROSS JOIN (VALUES ('workspace'), ('realm'), ('client'), ('group')) AS kind(target_type)
WHERE s.built_in
ON CONFLICT (id) DO NOTHING;
