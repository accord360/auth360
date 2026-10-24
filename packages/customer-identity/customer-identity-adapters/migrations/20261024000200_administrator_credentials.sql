ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK (schema_version BETWEEN 1 AND 3);
-- The dedicated bootstrap marker below is the sole completion record.
ALTER TABLE customer_deployment DROP COLUMN bootstrap_completed;
CREATE TABLE customer_administrator_credentials (
    administrator_id UUID PRIMARY KEY REFERENCES customer_administrators(id),
    password_hash TEXT NOT NULL CHECK (length(password_hash) BETWEEN 1 AND 4096),
    revision BIGINT NOT NULL CHECK (revision > 0)
);
CREATE TABLE customer_bootstrap (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK(singleton),
    administrator_id UUID NOT NULL REFERENCES customer_administrators(id),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
UPDATE customer_installation SET schema_version = 3;
