ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 12);
CREATE TABLE customer_signing_keys (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    algorithm TEXT NOT NULL DEFAULT 'ES256' CHECK(algorithm='ES256'),
    backend TEXT NOT NULL CHECK(backend IN ('local_dev','aws_kms')),
    public_key BYTEA NOT NULL CHECK(octet_length(public_key)=65),
    protected_material BYTEA,
    status TEXT NOT NULL DEFAULT 'staged' CHECK(status IN ('staged','active','verifying','retired')),
    retain_until BIGINT,
    last_issued_expires_at BIGINT,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    CHECK((status='retired')=(protected_material IS NULL)),
    CHECK(status<>'verifying' OR retain_until IS NOT NULL)
);
CREATE UNIQUE INDEX customer_active_signing_key ON customer_signing_keys(identity_directory_id,algorithm) WHERE status='active';
CREATE TRIGGER customer_signing_keys_timestamps BEFORE UPDATE ON customer_signing_keys FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE FUNCTION customer_signing_key_identity_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.identity_directory_id<>OLD.identity_directory_id OR NEW.id<>OLD.id OR NEW.algorithm<>OLD.algorithm OR NEW.backend<>OLD.backend OR NEW.public_key<>OLD.public_key THEN
        RAISE EXCEPTION 'immutable signing key identity';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER customer_signing_key_identity BEFORE UPDATE ON customer_signing_keys FOR EACH ROW EXECUTE FUNCTION customer_signing_key_identity_immutable();
UPDATE customer_installation SET schema_version=12;
