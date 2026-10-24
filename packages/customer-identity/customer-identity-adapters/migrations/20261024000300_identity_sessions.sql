ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK (schema_version BETWEEN 1 AND 4);
CREATE TABLE customer_users (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    display_name TEXT NOT NULL CHECK (length(display_name) <= 200),
    status TEXT NOT NULL CHECK (status IN ('pending','active','suspended')),
    security_revision BIGINT NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    PRIMARY KEY(identity_directory_id,id)
);
CREATE TABLE customer_user_identifiers (
    identity_directory_id UUID NOT NULL,
    user_id UUID NOT NULL,
    normalized_identifier TEXT NOT NULL CHECK (length(normalized_identifier) BETWEEN 1 AND 320),
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY(identity_directory_id,normalized_identifier),
    UNIQUE(identity_directory_id,user_id),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE TABLE customer_user_credentials (
    identity_directory_id UUID NOT NULL,
    user_id UUID NOT NULL,
    password_hash TEXT NOT NULL CHECK (length(password_hash) BETWEEN 1 AND 4096),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    PRIMARY KEY(identity_directory_id,user_id),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE TABLE customer_user_sessions (
    identity_directory_id UUID NOT NULL,
    id UUID NOT NULL,
    user_id UUID NOT NULL,
    token_verifier BYTEA NOT NULL CHECK (octet_length(token_verifier)=32),
    security_revision BIGINT NOT NULL CHECK (security_revision > 0),
    issued_at_seconds BIGINT NOT NULL,
    expires_at_seconds BIGINT NOT NULL CHECK (expires_at_seconds > issued_at_seconds),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision > 0),
    PRIMARY KEY(identity_directory_id,id),
    UNIQUE(identity_directory_id,id,user_id),
    UNIQUE(identity_directory_id,token_verifier),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE INDEX customer_user_sessions_owner ON customer_user_sessions(identity_directory_id,user_id,id);
CREATE TABLE customer_administrator_sessions (
    id UUID PRIMARY KEY,
    administrator_id UUID NOT NULL REFERENCES customer_administrators(id),
    token_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(token_verifier)=32),
    security_revision BIGINT NOT NULL CHECK (security_revision > 0),
    issued_at_seconds BIGINT NOT NULL,
    expires_at_seconds BIGINT NOT NULL CHECK (expires_at_seconds > issued_at_seconds),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision > 0)
);
CREATE INDEX customer_administrator_sessions_owner ON customer_administrator_sessions(administrator_id,id);
CREATE TABLE customer_identity_audit (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    user_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    target_id UUID NOT NULL,
    revision BIGINT NOT NULL CHECK(revision>0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE TRIGGER customer_identity_audit_append_only BEFORE UPDATE OR DELETE ON customer_identity_audit
FOR EACH ROW EXECUTE FUNCTION reject_customer_audit_mutation();
CREATE TABLE customer_authentication_attempts (
    bucket BYTEA PRIMARY KEY CHECK(octet_length(bucket)=32),
    window_start BIGINT NOT NULL,
    attempts INTEGER NOT NULL CHECK(attempts>0)
);
UPDATE customer_installation SET schema_version=4;
