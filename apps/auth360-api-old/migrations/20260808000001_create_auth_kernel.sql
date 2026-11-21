CREATE TABLE realms (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rlm\_%' ESCAPE '\'),
    slug TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    issuer TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    security_config JSONB NOT NULL,
    config_revision BIGINT NOT NULL DEFAULT 1 CHECK (config_revision > 0),
    key_set_revision BIGINT NOT NULL DEFAULT 0 CHECK (key_set_revision >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (id, slug)
);

CREATE TABLE oauth_clients (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cli\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    client_type TEXT NOT NULL CHECK (client_type IN ('public', 'confidential')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    token_endpoint_auth_method TEXT NOT NULL
        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_basic', 'private_key_jwt')),
    grant_types TEXT[] NOT NULL,
    require_pkce BOOLEAN NOT NULL DEFAULT TRUE,
    require_dpop BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id)
);

CREATE INDEX oauth_clients_realm_status_idx ON oauth_clients (realm_id, status);

CREATE TABLE client_redirect_uris (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rdu\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, client_id, redirect_uri),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id)
);

CREATE TABLE client_credentials (
    id TEXT PRIMARY KEY CHECK (id LIKE 'crd\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    credential_type TEXT NOT NULL DEFAULT 'secret' CHECK (credential_type = 'secret'),
    verifier_version SMALLINT NOT NULL DEFAULT 1 CHECK (verifier_version = 1),
    secret_verifier BYTEA NOT NULL CHECK (octet_length(secret_verifier) = 32),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id),
    CHECK (expires_at IS NULL OR expires_at > created_at)
);

CREATE INDEX client_credentials_active_idx
    ON client_credentials (realm_id, client_id, status)
    WHERE revoked_at IS NULL;

CREATE TABLE resource_servers (
    id TEXT PRIMARY KEY CHECK (id LIKE 'res\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 2048),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    token_profile TEXT NOT NULL DEFAULT 'jwt' CHECK (token_profile = 'jwt'),
    require_dpop BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, audience)
);

CREATE TABLE scopes (
    id TEXT PRIMARY KEY CHECK (id LIKE 'scp\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    resource_server_id TEXT NOT NULL,
    name TEXT NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    description TEXT NOT NULL CHECK (length(trim(description)) BETWEEN 1 AND 500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, resource_server_id, name),
    FOREIGN KEY (realm_id, resource_server_id) REFERENCES resource_servers(realm_id, id)
);

CREATE TABLE client_allowed_scopes (
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, client_id, scope_id),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id),
    FOREIGN KEY (realm_id, scope_id) REFERENCES scopes(realm_id, id)
);

CREATE TABLE signing_keys (
    id TEXT PRIMARY KEY CHECK (id LIKE 'key\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id),
    kid TEXT NOT NULL CHECK (length(kid) BETWEEN 1 AND 128),
    algorithm TEXT NOT NULL CHECK (algorithm = 'ES256'),
    status TEXT NOT NULL CHECK (status IN ('staged', 'active', 'retiring', 'retired')),
    public_jwk JSONB NOT NULL,
    encrypted_private_key BYTEA NOT NULL,
    encryption_nonce BYTEA NOT NULL CHECK (octet_length(encryption_nonce) = 12),
    backend_ref TEXT NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    sign_until TIMESTAMPTZ NULL,
    verify_until TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, kid),
    CHECK (verify_until IS NULL OR verify_until >= not_before)
);

CREATE UNIQUE INDEX signing_keys_one_active_per_algorithm
    ON signing_keys (realm_id, algorithm)
    WHERE status = 'active';

CREATE INDEX signing_keys_publishable_idx
    ON signing_keys (realm_id, status, verify_until);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY CHECK (id LIKE 'aev\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id),
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 100),
    object_type TEXT NOT NULL CHECK (length(object_type) BETWEEN 1 AND 64),
    object_id TEXT NOT NULL CHECK (length(object_id) BETWEEN 1 AND 128),
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'deny')),
    request_id TEXT NULL CHECK (request_id IS NULL OR length(request_id) <= 128),
    trace_id TEXT NULL CHECK (trace_id IS NULL OR length(trace_id) <= 128),
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX audit_events_realm_occurred_idx
    ON audit_events (realm_id, occurred_at DESC);
CREATE INDEX audit_events_request_idx
    ON audit_events (request_id) WHERE request_id IS NOT NULL;

CREATE FUNCTION reject_audit_event_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit events are append-only';
END;
$$;

CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_audit_event_mutation();
