-- Operator-run forward-only contract phase. Intentionally outside auto-start migrations:
-- startup must never remove legacy data before the reviewed per-Realm cutovers finish.
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM realms WHERE scope_authorization_model <> 'active') THEN
        RAISE EXCEPTION 'all Realms must complete scope cutover before finalization';
    END IF;
END $$;
ALTER TABLE resource_servers ALTER COLUMN slug SET NOT NULL;
DROP TABLE realm_role_permission_mappings;
DROP TABLE realm_permissions;
INSERT INTO scope_model_finalizations(version) VALUES(1);
