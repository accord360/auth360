-- Backfill every existing single-target role assignment onto a resource set.
--
-- Still no read path change: `resource_set_id` is populated but nothing resolves through it until
-- the parity check passes. The single-target columns stay authoritative and are dropped later.
--
-- Deduplication is by content. A Workspace with forty assignments to the same Realm gets one set,
-- not forty, so the resulting sets are reviewable by a human.

-- 0. Ensure every Workspace has a built-in set. The previous migration seeded one per Workspace
--    that existed when it ran; a Workspace created between the two migrations would otherwise have
--    nothing for its workspace-scoped assignments to map onto.
INSERT INTO workspace_resource_sets(id, workspace_id, name, description, built_in)
SELECT 'rsc_all_' || substr(md5(w.id), 1, 24), w.id, 'Entire workspace',
       'Every realm, client, and group in this workspace, including ones created later.', TRUE
FROM customer_workspaces w
WHERE NOT EXISTS (
    SELECT 1 FROM workspace_resource_sets s WHERE s.workspace_id = w.id AND s.built_in
)
ON CONFLICT (workspace_id, name) DO NOTHING;

INSERT INTO workspace_resource_set_bindings(
    id, resource_set_id, workspace_id, target_type, selector)
SELECT 'rsb_' || substr(md5(s.id || kind.target_type), 1, 26), s.id, s.workspace_id,
       kind.target_type, 'all'
FROM workspace_resource_sets s
CROSS JOIN (VALUES ('workspace'), ('realm'), ('client'), ('group')) AS kind(target_type)
WHERE s.built_in
ON CONFLICT (id) DO NOTHING;

-- 1. Workspace-wide assignments point at the built-in "Entire workspace" set.
UPDATE workspace_user_role_assignments assignment
SET resource_set_id = (
    SELECT s.id FROM workspace_resource_sets s
    WHERE s.workspace_id = assignment.workspace_id AND s.built_in
    LIMIT 1
)
WHERE assignment.target_type = 'workspace' AND assignment.resource_set_id IS NULL;

-- 2. One generated set per distinct Realm actually referenced by an assignment.
INSERT INTO workspace_resource_sets(id, workspace_id, name, description, built_in)
SELECT DISTINCT
    'rsc_rlm_' || substr(md5(a.workspace_id || ':' || a.realm_id), 1, 24),
    a.workspace_id,
    'Realm ' || a.realm_id,
    'Generated during the resource-set migration from a single-target role assignment.',
    FALSE
FROM workspace_user_role_assignments a
WHERE a.target_type = 'realm' AND a.realm_id IS NOT NULL AND a.resource_set_id IS NULL
ON CONFLICT (workspace_id, name) DO NOTHING;

INSERT INTO workspace_resource_set_bindings(
    id, resource_set_id, workspace_id, target_type, selector, realm_id)
SELECT DISTINCT
    'rsb_rlm_' || substr(md5(a.workspace_id || ':' || a.realm_id), 1, 24),
    'rsc_rlm_' || substr(md5(a.workspace_id || ':' || a.realm_id), 1, 24),
    a.workspace_id, 'realm', 'exact', a.realm_id
FROM workspace_user_role_assignments a
WHERE a.target_type = 'realm' AND a.realm_id IS NOT NULL AND a.resource_set_id IS NULL
ON CONFLICT (id) DO NOTHING;

UPDATE workspace_user_role_assignments a
SET resource_set_id = 'rsc_rlm_' || substr(md5(a.workspace_id || ':' || a.realm_id), 1, 24)
WHERE a.target_type = 'realm' AND a.realm_id IS NOT NULL AND a.resource_set_id IS NULL;

-- 3. One generated set per distinct Client actually referenced.
INSERT INTO workspace_resource_sets(id, workspace_id, name, description, built_in)
SELECT DISTINCT
    'rsc_cli_' || substr(md5(a.workspace_id || ':' || a.realm_id || ':' || a.client_id), 1, 24),
    a.workspace_id,
    'Client ' || a.client_id,
    'Generated during the resource-set migration from a single-target role assignment.',
    FALSE
FROM workspace_user_role_assignments a
WHERE a.target_type = 'client' AND a.client_id IS NOT NULL AND a.realm_id IS NOT NULL
  AND a.resource_set_id IS NULL
ON CONFLICT (workspace_id, name) DO NOTHING;

INSERT INTO workspace_resource_set_bindings(
    id, resource_set_id, workspace_id, target_type, selector, realm_id, client_id)
SELECT DISTINCT
    'rsb_cli_' || substr(md5(a.workspace_id || ':' || a.realm_id || ':' || a.client_id), 1, 24),
    'rsc_cli_' || substr(md5(a.workspace_id || ':' || a.realm_id || ':' || a.client_id), 1, 24),
    a.workspace_id, 'client', 'exact', a.realm_id, a.client_id
FROM workspace_user_role_assignments a
WHERE a.target_type = 'client' AND a.client_id IS NOT NULL AND a.realm_id IS NOT NULL
  AND a.resource_set_id IS NULL
ON CONFLICT (id) DO NOTHING;

UPDATE workspace_user_role_assignments a
SET resource_set_id =
    'rsc_cli_' || substr(md5(a.workspace_id || ':' || a.realm_id || ':' || a.client_id), 1, 24)
WHERE a.target_type = 'client' AND a.client_id IS NOT NULL AND a.realm_id IS NOT NULL
  AND a.resource_set_id IS NULL;

-- 4. `platform` assignments are deliberately left without a resource set. The reserved platform
--    Workspace remains the only source of platform-scoped authority and does not gain sets, so a
--    NULL resource_set_id on a platform row is correct rather than missed work.

DO $$
DECLARE
    unmapped BIGINT;
    generated BIGINT;
BEGIN
    SELECT count(*) INTO unmapped
    FROM workspace_user_role_assignments
    WHERE resource_set_id IS NULL AND target_type <> 'platform' AND revoked_at IS NULL;

    -- Every live non-platform assignment must have landed on a set. Anything left means a
    -- target_type this migration does not know about, and enabling resource-set reads later would
    -- silently drop that authority.
    IF unmapped > 0 THEN
        RAISE EXCEPTION 'resource-set backfill left % live assignment(s) unmapped', unmapped;
    END IF;

    SELECT count(*) INTO generated FROM workspace_resource_sets WHERE NOT built_in;
    RAISE NOTICE 'resource-set backfill: % generated set(s), 0 unmapped', generated;
END $$;
