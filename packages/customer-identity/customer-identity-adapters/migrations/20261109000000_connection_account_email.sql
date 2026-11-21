-- Provider-returned display metadata is independent of opaque account identity.
ALTER TABLE customer_connections ADD COLUMN account_email text;
ALTER TABLE customer_connections ADD CONSTRAINT customer_connection_email_shape
    CHECK (account_email IS NULL OR (length(account_email) BETWEEN 3 AND 320
        AND account_email ~ '^[^[:space:]@]+@[^[:space:]@]+$'));
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 35);
UPDATE customer_installation SET schema_version=35;
