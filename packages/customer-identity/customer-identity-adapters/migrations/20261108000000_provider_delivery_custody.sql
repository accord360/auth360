-- Connection ciphertext retains its original context. Explicit customer consent authorizes
-- authenticated resealing into application/authorization-bound backend delivery custody.
ALTER TABLE customer_provider_authorizations ADD COLUMN delivery_ciphertext BYTEA;
CREATE OR REPLACE FUNCTION customer_provider_authorization_immutable() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN
 IF (to_jsonb(NEW)-ARRAY['revoked','delivery_ciphertext','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked','delivery_ciphertext','updated_at'])
    OR (OLD.revoked AND NOT NEW.revoked) THEN RAISE EXCEPTION 'immutable provider consent'; END IF;
 RETURN NEW;
END $$;
ALTER TABLE customer_provider_authorizations ADD CONSTRAINT provider_revoked_custody_absent
 CHECK(NOT revoked OR delivery_ciphertext IS NULL);
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 34);
UPDATE customer_installation SET schema_version=34;
