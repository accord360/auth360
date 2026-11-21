ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 24);
ALTER TABLE customer_administration_audit DROP CONSTRAINT customer_administration_audit_actor_kind_check;
ALTER TABLE customer_administration_audit ADD CONSTRAINT customer_administration_audit_actor_kind_check CHECK(actor_kind IN ('administrator','operator','bootstrap','public'));
UPDATE customer_installation SET schema_version=24;
