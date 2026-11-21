-- Every customer-owned record has database-maintained lifecycle timestamps.
-- Existing rows are backfilled with migration time when no creation time existed.
-- SQLx owns _sqlx_migrations and is deliberately excluded.
CREATE FUNCTION customer_touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.created_at := OLD.created_at;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
DO $$
DECLARE relation_name text;
BEGIN
    FOREACH relation_name IN ARRAY ARRAY[
        'customer_installation', 'customer_deployment', 'identity_directories',
        'customer_administrators', 'customer_administrator_grants',
        'customer_administration_audit', 'customer_administrator_credentials',
        'customer_bootstrap', 'customer_users', 'customer_user_identifiers',
        'customer_user_credentials', 'customer_user_sessions',
        'customer_administrator_sessions', 'customer_identity_audit',
        'customer_authentication_attempts'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now()', relation_name);
        EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now()', relation_name);
        EXECUTE format('CREATE TRIGGER customer_record_timestamps BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at()', relation_name);
    END LOOP;
END;
$$;
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK (schema_version BETWEEN 1 AND 5);
UPDATE customer_installation SET schema_version=5;
