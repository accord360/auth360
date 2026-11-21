-- Existing clients preserve explicit assignment semantics.
ALTER TABLE customer_clients ADD COLUMN admission TEXT NOT NULL DEFAULT 'assigned_only'
    CHECK (admission IN ('assigned_only','verified_directory_members'));
ALTER TABLE customer_clients ADD CONSTRAINT customer_client_admission_oidc CHECK (
    admission = 'assigned_only' OR (authorization_code AND NOT client_credentials AND 'openid'=ANY(oidc_scopes))
);
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 32);
UPDATE customer_installation SET schema_version=32;
