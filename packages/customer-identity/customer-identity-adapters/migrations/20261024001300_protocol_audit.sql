ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 14);
ALTER TABLE customer_resource_scopes ADD CONSTRAINT customer_scope_resource_identity UNIQUE(identity_directory_id,id,resource_server_id);
ALTER TABLE customer_oauth_grant_scopes ADD CONSTRAINT customer_grant_scope_resource FOREIGN KEY(identity_directory_id,scope_id,resource_id) REFERENCES customer_resource_scopes(identity_directory_id,id,resource_server_id);
CREATE TABLE customer_protocol_audit (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 client_id UUID NOT NULL,
 user_id UUID,
 action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 100),
 target_id UUID NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE TRIGGER customer_protocol_audit_timestamps BEFORE UPDATE ON customer_protocol_audit FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TRIGGER customer_protocol_audit_append_only BEFORE UPDATE OR DELETE ON customer_protocol_audit FOR EACH ROW EXECUTE FUNCTION reject_customer_audit_mutation();
UPDATE customer_installation SET schema_version=14;
