ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 7);
CREATE TABLE customer_groups (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled','retired')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id)
);
CREATE TRIGGER customer_groups_timestamps BEFORE UPDATE ON customer_groups FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TABLE customer_group_memberships (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    group_id UUID NOT NULL,
    user_id UUID NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    UNIQUE(identity_directory_id,group_id,user_id),
    FOREIGN KEY(identity_directory_id,group_id) REFERENCES customer_groups(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE INDEX customer_group_memberships_page ON customer_group_memberships(identity_directory_id,group_id,id);
CREATE TRIGGER customer_group_memberships_timestamps BEFORE UPDATE ON customer_group_memberships FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=7;
