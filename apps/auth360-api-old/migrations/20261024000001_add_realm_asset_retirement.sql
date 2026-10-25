-- Logical retirement preserves protocol/audit lineage. Applied migrations remain immutable.
ALTER TABLE realm_users ADD COLUMN deleted_at TIMESTAMPTZ;
ALTER TABLE oauth_clients ADD COLUMN deleted_at TIMESTAMPTZ;
ALTER TABLE realm_users ADD CONSTRAINT retired_user_disabled CHECK (deleted_at IS NULL OR status='disabled');
ALTER TABLE oauth_clients ADD CONSTRAINT retired_client_disabled CHECK (deleted_at IS NULL OR status='disabled');

CREATE FUNCTION prevent_asset_restoration() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.deleted_at IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'Deleted assets cannot be restored or modified' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER retired_asset_immutable BEFORE UPDATE ON realm_users
    FOR EACH ROW EXECUTE FUNCTION prevent_asset_restoration();
CREATE TRIGGER retired_asset_immutable BEFORE UPDATE ON oauth_clients
    FOR EACH ROW EXECUTE FUNCTION prevent_asset_restoration();

-- Serialize with retirement before checking new assignments, including direct SQL writers.
CREATE FUNCTION reject_retired_asset_reference() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE data JSONB;
BEGIN
    PERFORM 1 FROM realms WHERE id=NEW.realm_id FOR NO KEY UPDATE;
    data := to_jsonb(NEW);
    IF data->>'realm_user_id' IS NOT NULL AND EXISTS (
        SELECT 1 FROM realm_users WHERE realm_id=NEW.realm_id AND id=data->>'realm_user_id' AND deleted_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Realm user was deleted' USING ERRCODE='23514';
    END IF;
    IF data->>'client_id' IS NOT NULL AND EXISTS (
        SELECT 1 FROM oauth_clients WHERE realm_id=NEW.realm_id AND id=data->>'client_id' AND deleted_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'OAuth client was deleted' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
DO $$
DECLARE table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
      'realm_group_user_mappings','realm_user_role_mappings','client_user_mappings',
      'client_group_mappings','client_scope_mappings','realm_user_identifiers',
      'realm_user_credentials','client_credentials','client_redirect_uris',
      'realm_external_identities','realm_user_sessions','realm_credential_recoveries',
      'authorization_interactions','authorization_codes','refresh_families'
    ] LOOP
      EXECUTE format('CREATE TRIGGER reject_retired_reference BEFORE INSERT ON %I FOR EACH ROW EXECUTE FUNCTION reject_retired_asset_reference()', table_name);
    END LOOP;
END $$;
