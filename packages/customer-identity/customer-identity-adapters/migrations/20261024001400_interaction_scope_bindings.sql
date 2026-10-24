ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 15);
ALTER TABLE customer_oauth_interactions ADD COLUMN client_revision BIGINT NOT NULL DEFAULT 1 CHECK(client_revision>0);
ALTER TABLE customer_oauth_interactions ADD COLUMN scope_snapshot JSONB NOT NULL DEFAULT '[]' CHECK(jsonb_typeof(scope_snapshot)='array' AND jsonb_array_length(scope_snapshot)<=100);
UPDATE customer_installation SET schema_version=15;
