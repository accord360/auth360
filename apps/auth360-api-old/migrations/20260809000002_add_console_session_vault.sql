CREATE TABLE console_login_attempts (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cla\_%' ESCAPE '\'),
    handle_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(handle_verifier) = 32),
    state_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(state_verifier) = 32),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    return_to TEXT NOT NULL CHECK (length(return_to) BETWEEN 1 AND 512),
    pkce_ciphertext BYTEA NOT NULL CHECK (octet_length(pkce_ciphertext) BETWEEN 59 AND 144),
    pkce_nonce BYTEA NOT NULL CHECK (octet_length(pkce_nonce) = 12),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, client_id, redirect_uri)
        REFERENCES client_redirect_uris(realm_id, client_id, redirect_uri),
    CHECK (expires_at > created_at)
);

CREATE INDEX console_login_attempts_expiry_idx
    ON console_login_attempts(expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE console_bff_sessions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cbs\_%' ESCAPE '\'),
    handle_verifier BYTEA NOT NULL UNIQUE CHECK (octet_length(handle_verifier) = 32),
    csrf_verifier BYTEA NOT NULL CHECK (octet_length(csrf_verifier) = 32),
    operator_session_id TEXT NOT NULL REFERENCES operator_sessions(id),
    operator_id TEXT NOT NULL REFERENCES operator_principals(id),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    authorization_revision BIGINT NOT NULL CHECK (authorization_revision > 0),
    session_revision BIGINT NOT NULL CHECK (session_revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id),
    CHECK (expires_at > created_at)
);

CREATE INDEX console_bff_sessions_active_idx
    ON console_bff_sessions(handle_verifier, expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX console_bff_sessions_operator_session_idx
    ON console_bff_sessions(operator_session_id, expires_at)
    WHERE revoked_at IS NULL;
