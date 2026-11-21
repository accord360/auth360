-- Workspace Groups bundle Workspace Users so Client access can be granted and revoked for a team
-- in one operation instead of one person at a time.
--
-- This migration is inert with respect to existing access. It adds three tables and two permission
-- codes; no existing read path changes meaning until the Client access resolver learns the Group
-- branch.
--
-- Cross-Workspace containment is enforced by composite foreign keys rather than by application
-- predicates, following the technique `realm_user_subjects` already uses: a foreign member or a
-- foreign Client assignment is unrepresentable in the schema, so isolation does not depend on every
-- future query remembering a WHERE clause.

CREATE TABLE workspace_groups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'grp\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$'),
    description TEXT NULL CHECK (description IS NULL OR length(description) <= 1000),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    -- Names and slugs are unique only within their owning Workspace; two customers may both have
    -- an "Engineering" Group.
    UNIQUE (workspace_id, slug),
    -- Referenced by the composite foreign keys below.
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    CHECK (
        (status = 'active' AND disabled_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL)
    )
);

CREATE INDEX workspace_groups_workspace_status_idx
    ON workspace_groups(workspace_id, status, created_at, id);

CREATE TABLE workspace_group_members (
    id TEXT PRIMARY KEY CHECK (id LIKE 'gmb\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    group_id TEXT NOT NULL,
    workspace_user_id TEXT NOT NULL,
    created_by_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Membership is present or absent rather than active or revoked: removing a member removes the
    -- row, so the resolver never has to remember a status predicate on this table.
    UNIQUE (group_id, workspace_user_id),
    FOREIGN KEY (workspace_id, group_id)
        REFERENCES workspace_groups(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT
);

-- The access resolver joins from a User to the Groups conferring access, so index that direction.
CREATE INDEX workspace_group_members_user_idx
    ON workspace_group_members(workspace_user_id, group_id);
CREATE INDEX workspace_group_members_group_idx
    ON workspace_group_members(group_id, workspace_user_id);

CREATE TABLE client_group_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cga\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    assignment_revision BIGINT NOT NULL DEFAULT 1 CHECK (assignment_revision > 0),
    metadata JSONB NULL CHECK (metadata IS NULL OR jsonb_typeof(metadata) = 'object'),
    created_by_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, group_id)
        REFERENCES workspace_groups(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, created_by_workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT,
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);

-- A Group holds at most one active assignment per Client. Revoked rows are retained as history, so
-- the uniqueness is partial rather than total.
CREATE UNIQUE INDEX client_group_assignments_active_idx
    ON client_group_assignments(workspace_id, realm_id, client_id, group_id)
    WHERE status = 'active';
CREATE INDEX client_group_assignments_group_idx
    ON client_group_assignments(group_id, status);
CREATE INDEX client_group_assignments_client_idx
    ON client_group_assignments(workspace_id, realm_id, client_id, status, created_at, id);

-- Group administration is its own permission. Reusing user:* would let a Group administrator edit
-- Workspace Users as a side effect.
INSERT INTO management_permission_definitions(code, description) VALUES
    ('group:read', 'Read Workspace Groups and their membership'),
    ('group:write', 'Create, update, disable, and manage membership of Workspace Groups')
ON CONFLICT (code) DO NOTHING;
