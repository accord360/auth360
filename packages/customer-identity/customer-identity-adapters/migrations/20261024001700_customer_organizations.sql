ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 18);
ALTER TABLE identity_directories ADD COLUMN allow_organization_creation BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE customer_organizations (
 identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
 id UUID NOT NULL,
 name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 200),
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id)
);
CREATE TABLE customer_organization_memberships (
 identity_directory_id UUID NOT NULL,
 organization_id UUID NOT NULL,
 user_id UUID NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
 active BOOLEAN NOT NULL DEFAULT TRUE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,organization_id,user_id),
 FOREIGN KEY(identity_directory_id,organization_id) REFERENCES customer_organizations(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_organization_single_owner ON customer_organization_memberships(identity_directory_id,organization_id) WHERE role='owner' AND active;
CREATE INDEX customer_organization_user_memberships ON customer_organization_memberships(identity_directory_id,user_id,organization_id);
CREATE TRIGGER customer_organizations_timestamps BEFORE UPDATE ON customer_organizations FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TRIGGER customer_organization_memberships_timestamps BEFORE UPDATE ON customer_organization_memberships FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=18;
