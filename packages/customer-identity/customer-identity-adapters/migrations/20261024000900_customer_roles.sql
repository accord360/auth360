ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 10);
CREATE TABLE customer_roles (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 200),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_role_name ON customer_roles(identity_directory_id,name) WHERE NOT retired;
CREATE TRIGGER customer_roles_timestamps BEFORE UPDATE ON customer_roles FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TABLE customer_role_scopes (
    identity_directory_id UUID NOT NULL,
    role_id UUID NOT NULL,
    scope_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,role_id,scope_id),
    FOREIGN KEY(identity_directory_id,role_id) REFERENCES customer_roles(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,scope_id) REFERENCES customer_resource_scopes(identity_directory_id,id)
);
CREATE TRIGGER customer_role_scopes_timestamps BEFORE UPDATE ON customer_role_scopes FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TABLE customer_role_mappings (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    role_id UUID NOT NULL,
    user_id UUID,
    group_id UUID,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    CHECK((user_id IS NOT NULL)<>(group_id IS NOT NULL)),
    FOREIGN KEY(identity_directory_id,role_id) REFERENCES customer_roles(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,group_id) REFERENCES customer_groups(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_user_role_mapping ON customer_role_mappings(identity_directory_id,user_id,role_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX customer_group_role_mapping ON customer_role_mappings(identity_directory_id,group_id,role_id) WHERE group_id IS NOT NULL;
CREATE INDEX customer_role_mapping_dependencies ON customer_role_mappings(identity_directory_id,role_id);
CREATE TRIGGER customer_role_mappings_timestamps BEFORE UPDATE ON customer_role_mappings FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=10;
