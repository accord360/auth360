-- Ciphertext is bound to this database's immutable deployment identity, not its hostname.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 27);
ALTER TABLE customer_installation ADD COLUMN deployment_id UUID NOT NULL DEFAULT gen_random_uuid();
CREATE FUNCTION customer_deployment_identity_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id THEN RAISE EXCEPTION 'immutable deployment identity'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_deployment_identity BEFORE UPDATE ON customer_installation FOR EACH ROW EXECUTE FUNCTION customer_deployment_identity_immutable();
UPDATE customer_installation SET schema_version=27;
