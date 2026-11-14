ALTER TABLE platform_deployments ADD COLUMN custody_identity JSONB;
CREATE FUNCTION platform_custody_identity_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF OLD.custody_identity IS NOT NULL AND NEW.custody_identity IS DISTINCT FROM OLD.custody_identity THEN
 RAISE EXCEPTION 'immutable retained custody identity'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER platform_custody_identity BEFORE UPDATE ON platform_deployments FOR EACH ROW EXECUTE FUNCTION platform_custody_identity_immutable();
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version=7;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK(schema_version=7);
