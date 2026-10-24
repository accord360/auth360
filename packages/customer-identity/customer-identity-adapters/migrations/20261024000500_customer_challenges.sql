ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 6);

CREATE TABLE customer_user_challenges (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    user_id UUID NOT NULL,
    purpose TEXT NOT NULL CHECK(purpose IN ('activation','verification','recovery','invitation')),
    token_verifier BYTEA NOT NULL CHECK(octet_length(token_verifier)=32),
    security_revision BIGINT NOT NULL CHECK(security_revision>0),
    expires_at_seconds BIGINT NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    UNIQUE(identity_directory_id,id,user_id,purpose),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE INDEX customer_user_challenges_owner ON customer_user_challenges(identity_directory_id,user_id,purpose) WHERE NOT consumed;
CREATE TRIGGER customer_user_challenges_timestamps BEFORE UPDATE ON customer_user_challenges FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();

CREATE TABLE customer_delivery_outbox (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    user_id UUID NOT NULL,
    purpose TEXT NOT NULL,
    encrypted_payload BYTEA,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','leased','delivered','expired')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
    available_at_seconds BIGINT NOT NULL,
    expires_at_seconds BIGINT NOT NULL,
    lease_id UUID,
    lease_expires_at_seconds BIGINT,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,id,user_id,purpose) REFERENCES customer_user_challenges(identity_directory_id,id,user_id,purpose),
    CHECK ((status IN ('pending','leased') AND encrypted_payload IS NOT NULL AND octet_length(encrypted_payload) BETWEEN 29 AND 16413) OR (status IN ('delivered','expired') AND encrypted_payload IS NULL)),
    CHECK ((status='leased' AND lease_id IS NOT NULL AND lease_expires_at_seconds IS NOT NULL) OR (status<>'leased' AND lease_id IS NULL AND lease_expires_at_seconds IS NULL))
);
CREATE INDEX customer_delivery_outbox_due ON customer_delivery_outbox(available_at_seconds,id) WHERE status IN ('pending','leased');
CREATE TRIGGER customer_delivery_outbox_timestamps BEFORE UPDATE ON customer_delivery_outbox FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=6;
