-- SQL CHECK accepts UNKNOWN; explicitly reject partially populated nullable evidence.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 23);
ALTER TABLE customer_identity_providers ADD CONSTRAINT customer_provider_complete_custody CHECK(encrypted_secret IS NULL OR custody_backend IS NOT NULL);
ALTER TABLE customer_user_sessions ADD CONSTRAINT customer_session_complete_external_evidence CHECK(external_provider_id IS NULL OR (provider_revision IS NOT NULL AND link_revision IS NOT NULL AND policy_revision IS NOT NULL));
ALTER TABLE customer_oauth_interactions ADD CONSTRAINT customer_interaction_complete_membership CHECK((membership_revision IS NULL)=(organization_revision IS NULL));
ALTER TABLE customer_oauth_grants ADD CONSTRAINT customer_grant_complete_membership CHECK(organization_id IS NULL OR (membership_revision IS NOT NULL AND organization_revision IS NOT NULL));
UPDATE customer_installation SET schema_version=23;
