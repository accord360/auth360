ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 11);
CREATE TABLE customer_client_assignments (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    client_id UUID NOT NULL,
    user_id UUID,
    group_id UUID,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    CHECK((user_id IS NOT NULL)<>(group_id IS NOT NULL)),
    FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,group_id) REFERENCES customer_groups(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_client_user_assignment ON customer_client_assignments(identity_directory_id,client_id,user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX customer_client_group_assignment ON customer_client_assignments(identity_directory_id,client_id,group_id) WHERE group_id IS NOT NULL;
CREATE TRIGGER customer_client_assignments_timestamps BEFORE UPDATE ON customer_client_assignments FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=11;
