CREATE OR REPLACE FUNCTION reject_retired_asset_reference() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE data JSONB;
BEGIN
    PERFORM 1 FROM realms WHERE id=NEW.realm_id FOR NO KEY UPDATE;
    data := to_jsonb(NEW);
    IF TG_OP='UPDATE' AND (data->>'status' IN ('revoked','disabled') OR data->>'revoked_at' IS NOT NULL OR data->>'disabled_at' IS NOT NULL) THEN RETURN NEW; END IF;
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
      'realm_user_credentials','client_credentials','client_redirect_uris','realm_external_identities'
    ] LOOP
      EXECUTE format('CREATE TRIGGER reject_retired_reference_update BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION reject_retired_asset_reference()', table_name);
    END LOOP;
END $$;
