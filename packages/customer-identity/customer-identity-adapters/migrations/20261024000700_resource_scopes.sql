ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 8);
CREATE TABLE customer_resource_servers (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    slug TEXT NOT NULL CHECK(length(slug) BETWEEN 1 AND 63 AND slug ~ '^[a-z]([a-z0-9-]*[a-z0-9])?$'),
    name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 200),
    audience TEXT NOT NULL CHECK(length(audience) BETWEEN 1 AND 2048),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_resource_namespace ON customer_resource_servers(identity_directory_id,slug) WHERE NOT retired;
CREATE UNIQUE INDEX customer_resource_audience ON customer_resource_servers(identity_directory_id,audience) WHERE NOT retired;
CREATE TRIGGER customer_resource_servers_timestamps BEFORE UPDATE ON customer_resource_servers FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TABLE customer_resource_scopes (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    resource_server_id UUID NOT NULL,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128 AND name ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'),
    description TEXT NOT NULL DEFAULT '' CHECK(length(description)<=1000),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    UNIQUE(identity_directory_id,resource_server_id,id),
    FOREIGN KEY(identity_directory_id,resource_server_id) REFERENCES customer_resource_servers(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_resource_scope_name ON customer_resource_scopes(identity_directory_id,resource_server_id,name) WHERE NOT retired;
CREATE INDEX customer_resource_scope_page ON customer_resource_scopes(identity_directory_id,resource_server_id,id);
CREATE TRIGGER customer_resource_scopes_timestamps BEFORE UPDATE ON customer_resource_scopes FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=8;
