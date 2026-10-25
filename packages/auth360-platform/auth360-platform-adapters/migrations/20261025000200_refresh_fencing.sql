ALTER TABLE platform_sessions ADD COLUMN refresh_started_at TIMESTAMPTZ;
ALTER TABLE platform_sessions ADD CONSTRAINT platform_refresh_marker CHECK ((refresh_state = 'refreshing') = (refresh_started_at IS NOT NULL));
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version = 2;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK (schema_version = 2);
