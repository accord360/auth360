-- Separate durable admission from claiming a lease: permissions may change while
-- a worker waits for its per-deployment effect lock.
ALTER TABLE platform_jobs ADD COLUMN external_started_at TIMESTAMPTZ;
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version=5;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK(schema_version=5);
