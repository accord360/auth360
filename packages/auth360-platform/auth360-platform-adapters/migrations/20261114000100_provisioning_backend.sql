CREATE TABLE platform_runtime (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton),
 backend TEXT NOT NULL CHECK(backend IN ('compose','kubernetes')),
 ui_origin TEXT NOT NULL,
 api_domain TEXT NOT NULL
);
INSERT INTO platform_runtime VALUES(true,'compose','http://localhost:3000','localhost');
CREATE TABLE platform_custody_profiles (id UUID PRIMARY KEY CHECK(id<>'00000000-0000-0000-0000-000000000000'));
ALTER TABLE platform_deployments ADD COLUMN backend TEXT NOT NULL DEFAULT 'compose' CHECK(backend IN ('compose','kubernetes'));
ALTER TABLE platform_deployments ADD COLUMN custody_profile UUID UNIQUE REFERENCES platform_custody_profiles(id);
ALTER TABLE platform_deployments ADD COLUMN api_origin TEXT;
ALTER TABLE platform_deployments ADD COLUMN ui_origin TEXT;
ALTER TABLE platform_deployments ADD COLUMN ui_base_path TEXT;
UPDATE platform_deployments SET api_origin='http://localhost:'||api_port,
 ui_origin='http://localhost:3000',ui_base_path='/customer-identity/'||id;
ALTER TABLE platform_deployments ALTER COLUMN api_origin SET NOT NULL;
ALTER TABLE platform_deployments ALTER COLUMN ui_origin SET NOT NULL;
ALTER TABLE platform_deployments ALTER COLUMN ui_base_path SET NOT NULL;
ALTER TABLE platform_deployments ADD CHECK((backend='kubernetes')=(custody_profile IS NOT NULL));
CREATE FUNCTION platform_deployment_identity_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.id,NEW.workspace_id,NEW.backend,NEW.custody_profile,NEW.api_origin,NEW.ui_origin,NEW.ui_base_path,NEW.api_port,NEW.ui_port)
 IS DISTINCT FROM (OLD.id,OLD.workspace_id,OLD.backend,OLD.custody_profile,OLD.api_origin,OLD.ui_origin,OLD.ui_base_path,OLD.api_port,OLD.ui_port)
 THEN RAISE EXCEPTION 'immutable deployment identity'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER platform_deployment_identity BEFORE UPDATE ON platform_deployments FOR EACH ROW EXECUTE FUNCTION platform_deployment_identity_immutable();
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version=6;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK(schema_version=6);

-- Preserve internal legacy/test insert callers while deriving exact Compose identity.
CREATE FUNCTION platform_default_compose_identity() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.backend='compose' THEN
 NEW.api_origin=coalesce(NEW.api_origin,'http://localhost:'||NEW.api_port);
 NEW.ui_origin=coalesce(NEW.ui_origin,'http://localhost:3000');
 NEW.ui_base_path=coalesce(NEW.ui_base_path,'/customer-identity/'||NEW.id);
 END IF; RETURN NEW;
END $$;
CREATE TRIGGER platform_default_identity BEFORE INSERT ON platform_deployments FOR EACH ROW EXECUTE FUNCTION platform_default_compose_identity();
ALTER TABLE platform_jobs ADD COLUMN effect_fence BIGSERIAL UNIQUE;
