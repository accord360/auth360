-- Pin remote production identity without changing any existing local credential.
CREATE TABLE customer_remote_runtime_identity (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton),
 identity JSONB NOT NULL
);
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 41);
UPDATE customer_installation SET schema_version=41;
