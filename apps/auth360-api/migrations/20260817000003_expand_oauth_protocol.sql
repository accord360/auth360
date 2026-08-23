-- Expand phase, part 3 of 4: authorization interactions, consent, codes, and refresh families.
--
-- This restores the protocol state a Realm needs to actually be an OAuth authorization server.
-- Every secret here is stored as a keyed verifier only: no authorization code, refresh token, or
-- interaction handle is recoverable from this schema, so a database read yields nothing usable.
--
-- Two rules shape the design:
--
--   * Server-controlled state. The browser holds only an opaque interaction handle. Realm,
--     Client, redirect URI, PKCE challenge, requested scopes, state, and expiry live here, so a
--     browser cannot substitute a redirect URI or Client while continuing a flow.
--   * Single use, enforced by constraint. A consumed code or refresh token is marked rather than
--     deleted, so replay is detectable — which matters because replaying a refresh token must
--     revoke its whole family, not merely fail.

-- ---------------------------------------------------------------------------
-- Authorization interactions
-- ---------------------------------------------------------------------------

-- One authorization request in progress, spanning hosted login and consent.
CREATE TABLE authorization_interactions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'aix\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    -- Digest of the opaque handle the browser carries. The handle is issued once and never stored.
    handle_verifier BYTEA NOT NULL CHECK (octet_length(handle_verifier) = 32),
    -- Captured from the request and validated for exact equality against a registered URI before
    -- the interaction is created. Retained so the eventual redirect and the code binding both use
    -- this validated value rather than anything re-read from a later request.
    redirect_uri TEXT NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048),
    -- Space-delimited requested scopes. Narrowed to the approved set at consent; the code binds
    -- the approved set, never this one.
    requested_scope TEXT NOT NULL CHECK (length(requested_scope) <= 2048),
    client_state TEXT NOT NULL CHECK (length(client_state) <= 1024),
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) BETWEEN 43 AND 128),
    -- S256 only. `plain` is not representable, so a PKCE downgrade cannot be requested and
    -- therefore cannot be honoured by mistake.
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    stage TEXT NOT NULL CHECK (stage IN ('awaiting_login', 'awaiting_consent', 'completed', 'denied')),
    -- Set once hosted login succeeds. Until then the interaction has no subject, which is why
    -- both columns are nullable and constrained together below.
    realm_user_id TEXT NULL,
    realm_user_session_id TEXT NULL REFERENCES realm_user_sessions(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    -- An interaction at consent or completion must name its subject; one still awaiting login must
    -- not. Without this an interaction could reach consent with no authenticated Realm User, and
    -- consent would be collected from nobody.
    --
    -- `denied` is the one terminal state reachable from either side — a User can deny at consent,
    -- but a request can also be refused before login — so it constrains the subject neither way.
    CHECK (
        (stage = 'awaiting_login' AND realm_user_id IS NULL)
        OR (stage IN ('awaiting_consent', 'completed') AND realm_user_id IS NOT NULL)
        OR stage = 'denied'
    ),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    -- The subject must be a Realm User of this interaction's own Realm, so hosted login cannot
    -- bind a User from elsewhere.
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX authorization_interactions_handle_key
    ON authorization_interactions(handle_verifier);

CREATE INDEX authorization_interactions_expiry_idx
    ON authorization_interactions(expires_at)
    WHERE consumed_at IS NULL;

-- A recorded consent decision.
--
-- Retained after the interaction is gone: it is the evidence that a User approved a scope set for
-- a Client, and it is what lets a later authorization skip a consent prompt.
CREATE TABLE consent_decisions (
    id TEXT PRIMARY KEY CHECK (id LIKE 'cnd\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approve', 'deny')),
    -- Exactly the scopes shown to the User. A decision covers the whole displayed set, so this
    -- cannot drift from what was consented to.
    scopes TEXT[] NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX consent_decisions_live_key
    ON consent_decisions(realm_id, client_id, realm_user_id)
    WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- Authorization codes
-- ---------------------------------------------------------------------------

CREATE TABLE authorization_codes (
    id TEXT PRIMARY KEY CHECK (id LIKE 'azc\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    -- The code is bound to the session that authenticated it. If that session is revoked before
    -- the exchange, the code must not produce a token.
    realm_user_session_id TEXT NOT NULL REFERENCES realm_user_sessions(id) ON DELETE CASCADE,
    code_verifier_digest BYTEA NOT NULL CHECK (octet_length(code_verifier_digest) = 32),
    -- Must match the token request's `redirect_uri` exactly. Stored from the validated
    -- interaction, not from the token request.
    redirect_uri TEXT NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048),
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) BETWEEN 43 AND 128),
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    -- The approved scopes, which may be narrower than those requested.
    scopes TEXT[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    -- Marked rather than deleted, so a second presentation is recognisable as a replay instead of
    -- indistinguishable from an expired code.
    consumed_at TIMESTAMPTZ NULL,
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX authorization_codes_verifier_key ON authorization_codes(code_verifier_digest);

CREATE INDEX authorization_codes_expiry_idx
    ON authorization_codes(expires_at)
    WHERE consumed_at IS NULL;

-- ---------------------------------------------------------------------------
-- Refresh families
-- ---------------------------------------------------------------------------

-- A refresh-token family: one lineage of rotations descending from a single authorization.
--
-- The family exists so that replay has somewhere to act. Presenting an already-consumed token
-- means the token leaked or a client raced, and the safe response is to revoke every token in the
-- lineage rather than only the one presented.
CREATE TABLE refresh_families (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rtf\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    realm_user_session_id TEXT NOT NULL REFERENCES realm_user_sessions(id) ON DELETE CASCADE,
    scopes TEXT[] NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    revocation_reason TEXT NULL CHECK (
        revocation_reason IS NULL
        OR revocation_reason IN ('replay_detected', 'session_revoked', 'lifecycle_change', 'administrative', 'logout')
    ),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    CHECK ((revoked_at IS NULL) OR (revocation_reason IS NOT NULL)),
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE INDEX refresh_families_user_idx ON refresh_families(realm_id, realm_user_id, status);

CREATE TABLE refresh_tokens (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rtk\_%' ESCAPE '\'),
    family_id TEXT NOT NULL REFERENCES refresh_families(id) ON DELETE CASCADE,
    realm_id TEXT NOT NULL,
    token_verifier BYTEA NOT NULL CHECK (octet_length(token_verifier) = 32),
    -- Position in the lineage. Rotation appends a generation; the previous one is consumed in the
    -- same transaction, so at most one generation is usable at a time.
    generation INTEGER NOT NULL CHECK (generation > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    replaced_by_id TEXT NULL REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    UNIQUE (family_id, generation),
    -- A token that was rotated must be consumed, and a consumed token that was not replaced is
    -- either the end of a lineage or a detected replay.
    CHECK ((replaced_by_id IS NULL) OR (consumed_at IS NOT NULL))
);

CREATE UNIQUE INDEX refresh_tokens_verifier_key ON refresh_tokens(token_verifier);

-- At most one usable token per family. This is the constraint that makes rotation safe under
-- concurrency: two simultaneous refreshes cannot both leave a live successor.
CREATE UNIQUE INDEX refresh_tokens_single_live_key
    ON refresh_tokens(family_id)
    WHERE consumed_at IS NULL;

-- ---------------------------------------------------------------------------
-- Issuance evidence
-- ---------------------------------------------------------------------------

-- That a token was issued, and to whom. Carries no token material at all — not even a digest —
-- because it exists for an administrator investigating access, not for validation.
CREATE TABLE issued_tokens (
    id TEXT PRIMARY KEY CHECK (id LIKE 'itk\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    grant_type TEXT NOT NULL CHECK (grant_type IN ('authorization_code', 'refresh_token')),
    scopes TEXT[] NOT NULL,
    -- The signing key used, so a key compromise can be scoped to the tokens it signed.
    signing_key_id TEXT NULL REFERENCES signing_keys(id) ON DELETE SET NULL,
    refresh_family_id TEXT NULL REFERENCES refresh_families(id) ON DELETE SET NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    access_token_expires_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id) ON DELETE CASCADE
);

CREATE INDEX issued_tokens_user_idx ON issued_tokens(realm_id, realm_user_id, issued_at DESC);
CREATE INDEX issued_tokens_client_idx ON issued_tokens(realm_id, client_id, issued_at DESC);
