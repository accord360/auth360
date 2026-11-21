-- Dedicated resource identities keep provider permissions distinct from local action scopes.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 30);
ALTER TABLE customer_connector_registrations ADD COLUMN resource_server_id UUID;
ALTER TABLE customer_connector_registrations ADD COLUMN action_scope_id UUID;
INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience)
 SELECT identity_directory_id,id,'connector-'||replace(id::text,'-',''),name||' actions',
 (SELECT issuer FROM identity_directories WHERE id=identity_directory_id)||'/connector-actions/'||id::text
 FROM customer_connector_registrations;
INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name,description)
 SELECT identity_directory_id,id,id,CASE kind WHEN 'google_calendar' THEN 'calendar.availability.read' ELSE 'service.read' END,
 CASE kind WHEN 'google_calendar' THEN 'Read primary-calendar busy intervals; no event contents.' ELSE 'Read only the configured response fields from this service.' END
 FROM customer_connector_registrations;
UPDATE customer_connector_registrations SET resource_server_id=id,action_scope_id=id;
ALTER TABLE customer_connector_registrations ADD CONSTRAINT connector_resource_scope_fk
 FOREIGN KEY(identity_directory_id,resource_server_id,action_scope_id)
 REFERENCES customer_resource_scopes(identity_directory_id,resource_server_id,id);
-- Provision even direct/internal inserts atomically, preserving existing fixture and API writers.
CREATE FUNCTION customer_connector_resources() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience)
 VALUES(NEW.identity_directory_id,NEW.id,'connector-'||replace(NEW.id::text,'-',''),NEW.name||' actions',
 (SELECT issuer FROM identity_directories WHERE id=NEW.identity_directory_id)||'/connector-actions/'||NEW.id::text);
 INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name,description)
 VALUES(NEW.identity_directory_id,NEW.id,NEW.id,CASE NEW.kind WHEN 'google_calendar' THEN 'calendar.availability.read' ELSE 'service.read' END,
 CASE NEW.kind WHEN 'google_calendar' THEN 'Read primary-calendar busy intervals; no event contents.' ELSE 'Read only the configured response fields from this service.' END);
 NEW.resource_server_id=NEW.id; NEW.action_scope_id=NEW.id;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_connector_resources BEFORE INSERT ON customer_connector_registrations FOR EACH ROW EXECUTE FUNCTION customer_connector_resources();
ALTER TABLE customer_connector_registrations ALTER COLUMN resource_server_id SET NOT NULL;
ALTER TABLE customer_connector_registrations ALTER COLUMN action_scope_id SET NOT NULL;
UPDATE customer_installation SET schema_version=30;
