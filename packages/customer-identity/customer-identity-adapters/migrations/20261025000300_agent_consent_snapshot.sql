-- Freeze the requested agent mapping without changing existing OAuth interactions.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 28);
ALTER TABLE customer_oauth_interactions ADD COLUMN agent_id UUID;
ALTER TABLE customer_oauth_interactions ADD COLUMN agent_snapshot JSONB;
ALTER TABLE customer_oauth_interactions ADD CONSTRAINT customer_interaction_agent_fk FOREIGN KEY(identity_directory_id,agent_id) REFERENCES customer_agents(identity_directory_id,id);
ALTER TABLE customer_oauth_interactions ADD CONSTRAINT customer_interaction_agent_snapshot CHECK((agent_id IS NULL AND agent_snapshot IS NULL) OR (agent_id IS NOT NULL AND agent_snapshot IS NOT NULL AND connector_id IS NOT NULL));
UPDATE customer_installation SET schema_version=28;
