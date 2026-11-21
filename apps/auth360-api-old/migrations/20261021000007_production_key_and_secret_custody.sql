-- Add backend-aware custody without rewriting existing local key material.
ALTER TABLE signing_keys ALTER COLUMN encrypted_private_key DROP NOT NULL;
ALTER TABLE signing_keys ALTER COLUMN encryption_nonce DROP NOT NULL;
ALTER TABLE signing_keys ADD COLUMN backend_kind TEXT NOT NULL DEFAULT 'local_dev'
    CHECK(backend_kind IN ('local_dev','aws_kms'));
ALTER TABLE signing_keys ADD CONSTRAINT signing_backend_material CHECK(
    (backend_kind='local_dev' AND encrypted_private_key IS NOT NULL AND encryption_nonce IS NOT NULL)
    OR (backend_kind='aws_kms' AND encrypted_private_key IS NULL AND encryption_nonce IS NULL AND backend_ref LIKE 'arn:%:kms:%:key/%'));
CREATE UNIQUE INDEX signing_remote_reference_key ON signing_keys(backend_ref) WHERE backend_kind='aws_kms';

CREATE TABLE encrypted_secret_records (
    id TEXT PRIMARY KEY CHECK(id LIKE 'sec\_%' ESCAPE '\'),
    plane TEXT NOT NULL CHECK(plane IN ('management','application')),
    realm_id TEXT REFERENCES realms(id) ON DELETE RESTRICT,
    purpose TEXT NOT NULL CHECK(purpose IN ('provider_client_secret','oauth_refresh_token','api_key','bearer_token','basic_auth','mfa_seed')),
    label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 120),
    active_version BIGINT NOT NULL DEFAULT 1 CHECK(active_version>0),
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','retired')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK((plane='management' AND realm_id IS NULL) OR (plane='application' AND realm_id IS NOT NULL))
);
CREATE TABLE encrypted_secret_versions (
    secret_id TEXT NOT NULL REFERENCES encrypted_secret_records(id) ON DELETE RESTRICT,
    version BIGINT NOT NULL CHECK(version>0),
    ciphertext BYTEA NOT NULL CHECK(octet_length(ciphertext) BETWEEN 17 AND 65552),
    nonce BYTEA NOT NULL CHECK(octet_length(nonce)=12),
    encrypted_data_key BYTEA NOT NULL CHECK(octet_length(encrypted_data_key)>0),
    wrapping_key_ref TEXT NOT NULL,
    wrapping_revision BIGINT NOT NULL DEFAULT 1 CHECK(wrapping_revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(secret_id,version)
);
ALTER TABLE encrypted_secret_records ADD CONSTRAINT active_secret_version
    FOREIGN KEY(id,active_version) REFERENCES encrypted_secret_versions(secret_id,version) DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX encrypted_secret_realm_directory ON encrypted_secret_records(realm_id,id) WHERE plane='application';
-- Ownership and purpose are authenticated cryptographic context, never mutable metadata.
CREATE FUNCTION preserve_secret_context() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.plane,NEW.realm_id,NEW.purpose) IS DISTINCT FROM (OLD.id,OLD.plane,OLD.realm_id,OLD.purpose) THEN
        RAISE EXCEPTION 'Secret ownership and purpose are immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER secret_context_immutable BEFORE UPDATE ON encrypted_secret_records FOR EACH ROW EXECUTE FUNCTION preserve_secret_context();
