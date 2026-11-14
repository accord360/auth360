-- Additive policy: preserve all credentials and current authentication behavior.
ALTER TABLE identity_directories ADD COLUMN passwords_allowed BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 39);
UPDATE customer_installation SET schema_version=39;
