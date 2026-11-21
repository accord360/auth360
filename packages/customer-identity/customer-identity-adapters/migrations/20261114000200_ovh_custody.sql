-- Existing protected records retain their backend and immutable identity.
ALTER TABLE customer_signing_keys DROP CONSTRAINT customer_signing_keys_backend_check;
ALTER TABLE customer_signing_keys ADD CONSTRAINT customer_signing_keys_backend_check CHECK(backend IN ('local_dev','aws_kms','ovh_kms'));
ALTER TABLE customer_external_transactions DROP CONSTRAINT customer_external_transactions_custody_backend_check;
ALTER TABLE customer_external_transactions ADD CONSTRAINT customer_external_transactions_custody_backend_check CHECK(custody_backend IN ('local_dev','aws_kms','ovh_kms'));
ALTER TABLE customer_identity_providers DROP CONSTRAINT customer_identity_providers_check;
ALTER TABLE customer_identity_providers ADD CONSTRAINT customer_identity_providers_check CHECK(
 (secret_version IS NULL AND encrypted_secret IS NULL AND custody_backend IS NULL) OR
 (secret_version IS NOT NULL AND encrypted_secret IS NOT NULL AND custody_backend IN ('local_dev','aws_kms','ovh_kms')));
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 40);
UPDATE customer_installation SET schema_version=40;
