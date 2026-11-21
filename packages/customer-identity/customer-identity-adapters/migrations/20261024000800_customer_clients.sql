ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 9);
CREATE TABLE customer_clients (
    identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
    id UUID NOT NULL,
    name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 200),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    authentication TEXT NOT NULL CHECK(authentication IN ('none','client_secret_basic')),
    authorization_code BOOLEAN NOT NULL,
    refresh_token BOOLEAN NOT NULL,
    client_credentials BOOLEAN NOT NULL,
    require_pkce BOOLEAN NOT NULL CHECK(require_pkce),
    require_dpop BOOLEAN NOT NULL,
    redirect_uris TEXT[] NOT NULL CHECK(cardinality(redirect_uris)<=20),
    post_logout_redirect_uris TEXT[] NOT NULL CHECK(cardinality(post_logout_redirect_uris)<=20),
    oidc_scopes TEXT[] NOT NULL CHECK(cardinality(oidc_scopes)<=3 AND oidc_scopes <@ ARRAY['openid','profile','email']::TEXT[]),
    secret_verifier BYTEA CHECK(secret_verifier IS NULL OR octet_length(secret_verifier)=32),
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,id),
    CHECK(authorization_code OR client_credentials),
    CHECK(NOT refresh_token OR authorization_code),
    CHECK(NOT client_credentials OR (authentication='client_secret_basic' AND NOT authorization_code AND NOT refresh_token)),
    CHECK(authentication<>'none' OR secret_verifier IS NULL),
    CHECK(NOT authorization_code OR cardinality(redirect_uris)>0),
    CHECK(authorization_code OR (cardinality(redirect_uris)=0 AND cardinality(post_logout_redirect_uris)=0 AND cardinality(oidc_scopes)=0))
);
CREATE TRIGGER customer_clients_timestamps BEFORE UPDATE ON customer_clients FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TABLE customer_client_scopes (
    identity_directory_id UUID NOT NULL,
    client_id UUID NOT NULL,
    scope_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(identity_directory_id,client_id,scope_id),
    FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
    FOREIGN KEY(identity_directory_id,scope_id) REFERENCES customer_resource_scopes(identity_directory_id,id)
);
CREATE INDEX customer_client_scope_dependencies ON customer_client_scopes(identity_directory_id,scope_id);
CREATE TRIGGER customer_client_scopes_timestamps BEFORE UPDATE ON customer_client_scopes FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
UPDATE customer_installation SET schema_version=9;
