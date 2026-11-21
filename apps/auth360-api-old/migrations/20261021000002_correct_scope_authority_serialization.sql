-- Correct the first expand migration without changing an already-applied checksum.
-- NO KEY UPDATE serializes authority decisions while allowing audit FK key-share locks.
CREATE OR REPLACE FUNCTION serialize_scope_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE affected_realm TEXT;
BEGIN
    affected_realm := CASE WHEN TG_OP = 'DELETE' THEN OLD.realm_id ELSE NEW.realm_id END;
    PERFORM 1 FROM realms WHERE id = affected_realm FOR NO KEY UPDATE;
    IF TG_OP = 'UPDATE' AND NEW.realm_id IS DISTINCT FROM OLD.realm_id THEN
        RAISE EXCEPTION 'Realm ownership is immutable' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END;
$$;
CREATE TRIGGER scope_authority_serialize BEFORE INSERT OR UPDATE OR DELETE ON realm_permissions
    FOR EACH ROW EXECUTE FUNCTION serialize_scope_authority();
CREATE TRIGGER scope_authority_serialize BEFORE INSERT OR UPDATE OR DELETE ON realm_role_permission_mappings
    FOR EACH ROW EXECUTE FUNCTION serialize_scope_authority();
ALTER TABLE client_scope_mappings DROP CONSTRAINT client_scope_mappings_realm_id_scope_id_fkey;
ALTER TABLE client_scope_mappings ADD CONSTRAINT client_scope_mappings_realm_id_scope_id_fkey
    FOREIGN KEY (realm_id,scope_id) REFERENCES scopes(realm_id,id) ON DELETE RESTRICT;
