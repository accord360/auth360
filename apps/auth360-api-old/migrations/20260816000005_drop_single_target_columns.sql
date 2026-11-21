-- Drop the single-target columns from role assignments. Targeting now lives entirely in the
-- resource set.
--
-- This runs only after effective-permission parity was verified between the two paths — see
-- `tests/resource_set_parity.rs`, which stages migrations up to the backfill precisely so both
-- representations still exist while it compares them.
--
-- `platform` assignments are the one shape that never gained a resource set: the reserved platform
-- Workspace is the only source of platform-scoped authority and is not expressed as a set. That
-- distinction has to survive the drop, so it moves onto a boolean rather than being inferred from
-- a column that is about to disappear.

ALTER TABLE workspace_user_role_assignments
    ADD COLUMN platform_scoped BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE workspace_user_role_assignments
SET platform_scoped = TRUE
WHERE target_type = 'platform';

-- Every non-platform assignment must now carry a set, or authority would silently vanish with the
-- columns. This is the same guard the backfill applied, re-checked at the point of no return.
DO $$
DECLARE
    unmapped BIGINT;
BEGIN
    SELECT count(*) INTO unmapped
    FROM workspace_user_role_assignments
    WHERE resource_set_id IS NULL AND NOT platform_scoped AND revoked_at IS NULL;

    IF unmapped > 0 THEN
        RAISE EXCEPTION
            'refusing to drop single-target columns: % live assignment(s) have no resource set',
            unmapped;
    END IF;
END $$;

-- The scope-validation trigger reads NEW.target_type. Dropping a column does not rewrite
-- PL/pgSQL bodies, so the function has to be redefined against `platform_scoped` before the column
-- disappears — otherwise every insert fails at runtime with "record has no field", which no schema
-- check would have caught.
CREATE OR REPLACE FUNCTION validate_workspace_user_role_scope()
RETURNS TRIGGER AS $$
DECLARE role_allows_platform BOOLEAN;
BEGIN
    SELECT permits_platform_scope INTO role_allows_platform
    FROM management_roles WHERE id = NEW.role_id;

    IF NEW.platform_scoped AND NOT role_allows_platform THEN
        RAISE EXCEPTION 'role does not permit platform scope' USING ERRCODE = '23514';
    END IF;
    IF NOT NEW.platform_scoped AND role_allows_platform THEN
        RAISE EXCEPTION 'platform role requires platform scope' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP INDEX IF EXISTS workspace_user_role_assignments_active_exact_uq;

ALTER TABLE workspace_user_role_assignments
    DROP COLUMN target_type,
    DROP COLUMN realm_id,
    DROP COLUMN client_id;

-- One live assignment per (user, role, set). Platform rows carry no set, so they are excluded
-- rather than colliding on a NULL.
CREATE UNIQUE INDEX workspace_user_role_assignments_active_set_uq
    ON workspace_user_role_assignments(workspace_user_id, role_id, resource_set_id)
    WHERE revoked_at IS NULL AND resource_set_id IS NOT NULL;

CREATE INDEX workspace_user_role_assignments_set_idx
    ON workspace_user_role_assignments(workspace_id, resource_set_id)
    WHERE revoked_at IS NULL;
