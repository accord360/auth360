ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 22);
CREATE TABLE customer_federation_audit (
 identity_directory_id UUID NOT NULL,id UUID NOT NULL,provider_id UUID NOT NULL,user_id UUID,
 action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 100),target_id UUID NOT NULL,
 occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,provider_id) REFERENCES customer_identity_providers(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE TRIGGER customer_federation_audit_append_only BEFORE UPDATE OR DELETE ON customer_federation_audit FOR EACH ROW EXECUTE FUNCTION reject_customer_audit_mutation();
UPDATE customer_installation SET schema_version=22;
