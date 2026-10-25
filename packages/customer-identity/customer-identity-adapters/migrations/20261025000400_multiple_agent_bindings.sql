-- Preserve existing registrations while making connector mappings independently addressable.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 29);
CREATE TABLE customer_agent_bindings (
 identity_directory_id UUID NOT NULL,
 agent_id UUID NOT NULL,
 connector_id UUID NOT NULL,
 scope_id UUID NOT NULL,
 audience TEXT NOT NULL,
 action TEXT NOT NULL,
 enabled BOOLEAN NOT NULL DEFAULT true,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,agent_id,connector_id),
 FOREIGN KEY(identity_directory_id,agent_id) REFERENCES customer_agents(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,connector_id) REFERENCES customer_connector_registrations(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,scope_id) REFERENCES customer_resource_scopes(identity_directory_id,id)
);
INSERT INTO customer_agent_bindings(identity_directory_id,agent_id,connector_id,scope_id,audience,action)
 SELECT identity_directory_id,id,connector_id,scope_id,audience,action FROM customer_agents;
CREATE TRIGGER customer_agent_binding_timestamps BEFORE UPDATE ON customer_agent_bindings FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
-- Existing clients may still register their first binding using the original create contract.
CREATE FUNCTION customer_agent_initial_binding() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 INSERT INTO customer_agent_bindings(identity_directory_id,agent_id,connector_id,scope_id,audience,action)
 VALUES(NEW.identity_directory_id,NEW.id,NEW.connector_id,NEW.scope_id,NEW.audience,NEW.action);
 RETURN NEW;
END $$;
CREATE TRIGGER customer_agent_initial_binding AFTER INSERT ON customer_agents FOR EACH ROW EXECUTE FUNCTION customer_agent_initial_binding();
ALTER TABLE customer_connector_registrations DROP CONSTRAINT customer_connector_registrations_kind_check;
ALTER TABLE customer_connector_registrations ADD CONSTRAINT customer_connector_kind CHECK(kind IN ('google_calendar','oauth2','salesforce'));
ALTER TABLE customer_connector_registrations ADD COLUMN configuration TEXT;
ALTER TABLE customer_connector_registrations ADD COLUMN required_scopes TEXT[] NOT NULL DEFAULT ARRAY['https://www.googleapis.com/auth/calendar.freebusy'];
ALTER TABLE customer_agents DROP CONSTRAINT customer_agents_action_check;
ALTER TABLE customer_agents ADD CONSTRAINT customer_agents_action_check CHECK(action IN ('calendar.availability.read','service.read'));
ALTER TABLE customer_agent_grants DROP CONSTRAINT customer_agent_grants_action_check;
ALTER TABLE customer_agent_grants ADD CONSTRAINT customer_agent_grants_action_check CHECK(action IN ('calendar.availability.read','service.read'));
ALTER TABLE customer_agent_executions DROP CONSTRAINT customer_agent_executions_action_check;
ALTER TABLE customer_agent_executions ADD CONSTRAINT customer_agent_executions_action_check CHECK(action IN ('calendar.availability.read','service.read'));
UPDATE customer_installation SET schema_version=29;
