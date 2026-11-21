-- Preserve immutable consent when authorization-code exchange creates its token family.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 26);
ALTER TABLE customer_agent_grants ADD CONSTRAINT customer_agent_grant_principal_unique UNIQUE(identity_directory_id,id,client_id,user_id);
CREATE TABLE customer_agent_oauth_families (
 identity_directory_id UUID NOT NULL,
 oauth_grant_id UUID NOT NULL,
 delegation_id UUID NOT NULL,
 client_id UUID NOT NULL,
 user_id UUID NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,oauth_grant_id),
 FOREIGN KEY(identity_directory_id,oauth_grant_id,client_id,user_id) REFERENCES customer_oauth_grants(identity_directory_id,id,client_id,user_id),
 FOREIGN KEY(identity_directory_id,delegation_id,client_id,user_id) REFERENCES customer_agent_grants(identity_directory_id,id,client_id,user_id)
);
CREATE INDEX customer_agent_oauth_families_delegation ON customer_agent_oauth_families(identity_directory_id,delegation_id);
CREATE TRIGGER customer_agent_oauth_families_timestamps BEFORE UPDATE ON customer_agent_oauth_families FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TRIGGER customer_agent_oauth_families_immutable BEFORE UPDATE OR DELETE ON customer_agent_oauth_families FOR EACH ROW EXECUTE FUNCTION reject_customer_audit_mutation();
UPDATE customer_installation SET schema_version=26;
