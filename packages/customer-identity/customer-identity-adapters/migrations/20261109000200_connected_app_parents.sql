-- Connected apps own OAuth configurations; existing configuration/custody IDs stay intact.
CREATE TABLE customer_connected_apps (
 identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
 id UUID NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('salesforce','google_gmail','google_calendar','oauth2')),
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,kind),
 UNIQUE(identity_directory_id,id,kind)
);
CREATE TRIGGER customer_connected_apps_timestamps BEFORE UPDATE ON customer_connected_apps
 FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();

INSERT INTO customer_connected_apps(identity_directory_id,id,kind,name)
 SELECT d.id,gen_random_uuid(),p.kind,p.name FROM identity_directories d
 CROSS JOIN (VALUES ('salesforce','Salesforce'),('google_gmail','Gmail'),('google_calendar','Google Calendar')) p(kind,name);
INSERT INTO customer_connected_apps(identity_directory_id,id,kind,name)
 SELECT DISTINCT identity_directory_id,gen_random_uuid(),'oauth2','Custom OAuth service'
 FROM (SELECT DISTINCT identity_directory_id FROM customer_connector_registrations WHERE kind='oauth2') legacy;

ALTER TABLE customer_connector_registrations ADD COLUMN connected_app_id UUID;
-- The migration holds the table's DDL lock. Attach internal parent metadata even
-- to retired rows, preserving their retirement state and original timestamps.
ALTER TABLE customer_connector_registrations DISABLE TRIGGER customer_connector_retirement;
ALTER TABLE customer_connector_registrations DISABLE TRIGGER customer_connector_registrations_timestamps;
UPDATE customer_connector_registrations c SET connected_app_id=a.id
 FROM customer_connected_apps a WHERE a.identity_directory_id=c.identity_directory_id AND a.kind=c.kind;
ALTER TABLE customer_connector_registrations ENABLE TRIGGER customer_connector_registrations_timestamps;
ALTER TABLE customer_connector_registrations ENABLE TRIGGER customer_connector_retirement;
ALTER TABLE customer_connector_registrations ALTER COLUMN connected_app_id SET NOT NULL;
ALTER TABLE customer_connector_registrations ADD CONSTRAINT configuration_connected_app_fk
 FOREIGN KEY(identity_directory_id,connected_app_id,kind)
 REFERENCES customer_connected_apps(identity_directory_id,id,kind);
CREATE INDEX customer_configurations_by_connected_app
 ON customer_connector_registrations(identity_directory_id,connected_app_id,id) WHERE NOT retired;

CREATE FUNCTION customer_seed_connected_apps() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO customer_connected_apps(identity_directory_id,id,kind,name)
 SELECT NEW.id,gen_random_uuid(),p.kind,p.name
 FROM (VALUES ('salesforce','Salesforce'),('google_gmail','Gmail'),('google_calendar','Google Calendar')) p(kind,name);
 RETURN NEW;
END;
$$;
CREATE TRIGGER customer_directory_connected_apps AFTER INSERT ON identity_directories
 FOR EACH ROW EXECUTE FUNCTION customer_seed_connected_apps();

-- Compatibility for existing kind-based creation, including isolated fixtures.
-- The composite FK remains authoritative for explicitly supplied parent keys.
CREATE FUNCTION customer_assign_connected_app() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.connected_app_id IS NULL THEN
  INSERT INTO customer_connected_apps(identity_directory_id,id,kind,name)
   VALUES(NEW.identity_directory_id,gen_random_uuid(),NEW.kind,
    CASE NEW.kind WHEN 'salesforce' THEN 'Salesforce' WHEN 'google_gmail' THEN 'Gmail'
     WHEN 'google_calendar' THEN 'Google Calendar' ELSE 'Custom OAuth service' END)
   ON CONFLICT(identity_directory_id,kind) DO UPDATE SET kind=EXCLUDED.kind
   RETURNING id INTO NEW.connected_app_id;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER customer_configuration_connected_app BEFORE INSERT ON customer_connector_registrations
 FOR EACH ROW EXECUTE FUNCTION customer_assign_connected_app();

ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 37);
UPDATE customer_installation SET schema_version=37;
