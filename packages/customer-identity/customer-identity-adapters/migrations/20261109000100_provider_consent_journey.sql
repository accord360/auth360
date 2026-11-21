-- Developer-owned lifetime; customer forms never set the policy.
ALTER TABLE customer_provider_bindings ADD COLUMN authorization_duration_seconds INTEGER NOT NULL DEFAULT 3600
 CHECK (authorization_duration_seconds BETWEEN 1 AND 86400);
-- Fixed, server-produced delegation evidence; never store credentials here.
ALTER TABLE customer_protocol_audit ADD COLUMN delegation_details JSONB NOT NULL DEFAULT '{}'::jsonb
 CHECK (jsonb_typeof(delegation_details) = 'object');
ALTER TABLE customer_administration_audit ADD COLUMN delegation_details JSONB NOT NULL DEFAULT '{}'::jsonb
 CHECK (jsonb_typeof(delegation_details) = 'object');
CREATE INDEX customer_delegation_owner_history ON customer_protocol_audit
 (identity_directory_id,user_id,created_at DESC,id DESC) WHERE action LIKE 'provider_authorization.%';
-- Pre-upgrade unbound requests cannot silently acquire the new lifetime policy.
UPDATE customer_oauth_interactions SET consumed=true,revision=revision+1
 WHERE provider_snapshot IS NOT NULL AND NOT consumed;
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 36);
UPDATE customer_installation SET schema_version=36;
