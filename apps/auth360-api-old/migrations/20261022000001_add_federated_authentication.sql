-- Add upstream authentication without changing existing identity ownership.
-- Existing passwords, timestamps, and session security revisions remain authoritative.
ALTER TABLE encrypted_secret_records ADD CONSTRAINT secret_record_purpose_owner UNIQUE(id,plane,purpose);
ALTER TABLE users ADD COLUMN local_password_allowed BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE realm_users ADD COLUMN local_password_allowed BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE realms ADD COLUMN local_password_allowed BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE management_login_providers (
    id TEXT PRIMARY KEY,

    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
    kind TEXT NOT NULL CHECK(kind IN ('google','microsoft','custom')),
    issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
    client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 512),
    secret_id TEXT,
    secret_plane TEXT NOT NULL DEFAULT 'management' CHECK(secret_plane='management'),
    secret_purpose TEXT NOT NULL DEFAULT 'provider_client_secret' CHECK(secret_purpose='provider_client_secret'),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allow_signup BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(id,issuer),
    FOREIGN KEY(secret_id,secret_plane,secret_purpose) REFERENCES encrypted_secret_records(id,plane,purpose) ON DELETE RESTRICT
);
CREATE TABLE management_external_identities (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    UNIQUE(provider_id,issuer,subject),
    UNIQUE(user_id,id),
    FOREIGN KEY(provider_id,issuer) REFERENCES management_login_providers(id,issuer) ON DELETE RESTRICT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
);
ALTER TABLE user_sessions DROP CONSTRAINT user_sessions_authentication_method_check;
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_authentication_method_check
    CHECK(authentication_method IN ('password','bootstrap','oidc'));
ALTER TABLE user_sessions ADD COLUMN external_identity_id TEXT;
ALTER TABLE user_sessions ADD COLUMN amr TEXT[] NOT NULL DEFAULT ARRAY['pwd'];
ALTER TABLE user_sessions ADD COLUMN assurance TEXT NOT NULL DEFAULT 'single_factor' CHECK(assurance IN ('single_factor'));
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_method_evidence CHECK(
    (authentication_method='oidc' AND external_identity_id IS NOT NULL AND amr=ARRAY['oidc'])
    OR (authentication_method<>'oidc' AND external_identity_id IS NULL AND amr=ARRAY['pwd']));
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_external_owner
    FOREIGN KEY(user_id,external_identity_id) REFERENCES management_external_identities(user_id,id) ON DELETE RESTRICT;
CREATE TABLE management_authentication_transactions (
    id TEXT PRIMARY KEY,

    provider_id TEXT NOT NULL,
    provider_revision BIGINT NOT NULL,
    state_verifier BYTEA NOT NULL UNIQUE CHECK(octet_length(state_verifier)=32),
    browser_verifier BYTEA NOT NULL CHECK(octet_length(browser_verifier)=32),
    intent TEXT NOT NULL CHECK(intent IN ('login','link','signup')),
    user_id TEXT,
    session_id TEXT,
    interaction_id TEXT,
    tenant_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK(expires_at>created_at),
    CHECK((intent='link')=(user_id IS NOT NULL AND session_id IS NOT NULL)),
    CHECK(intent='link' OR (user_id IS NULL AND session_id IS NULL)),
    FOREIGN KEY(provider_id) REFERENCES management_login_providers(id) ON DELETE RESTRICT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
);
CREATE INDEX management_authentication_expiry ON management_authentication_transactions(expires_at,id);
CREATE INDEX management_external_identity_user ON management_external_identities(user_id) WHERE revoked_at IS NULL;

CREATE FUNCTION preserve_management_provider_identity() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.issuer,NEW.client_id) IS DISTINCT FROM
       (OLD.id,OLD.issuer,OLD.client_id) THEN
        RAISE EXCEPTION 'Provider identity is immutable' USING ERRCODE='23514';
    END IF;
    IF OLD.enabled AND NOT NEW.enabled THEN
        UPDATE user_sessions SET revoked_at=COALESCE(revoked_at,NOW()), revocation_reason='administrative'
        WHERE external_identity_id IN (SELECT id FROM management_external_identities WHERE provider_id=OLD.id);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER preserve_management_provider BEFORE UPDATE ON management_login_providers
    FOR EACH ROW EXECUTE FUNCTION preserve_management_provider_identity();
CREATE FUNCTION revoke_management_linked_sessions() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.user_id,NEW.provider_id,NEW.issuer,NEW.subject) IS DISTINCT FROM
       (OLD.id,OLD.user_id,OLD.provider_id,OLD.issuer,OLD.subject) THEN
        RAISE EXCEPTION 'External identity ownership is immutable' USING ERRCODE='23514';
    END IF;
    IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        UPDATE user_sessions SET revoked_at=COALESCE(revoked_at,NOW()), revocation_reason='credential_change'
        WHERE external_identity_id=OLD.id;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER revoke_management_linked_sessions AFTER UPDATE ON management_external_identities
    FOR EACH ROW EXECUTE FUNCTION revoke_management_linked_sessions();

CREATE TABLE realm_login_providers (
    id TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
    kind TEXT NOT NULL CHECK(kind IN ('google','microsoft','custom')),
    issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
    client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 512),
    secret_id TEXT,
    secret_plane TEXT NOT NULL DEFAULT 'application' CHECK(secret_plane='application'),
    secret_purpose TEXT NOT NULL DEFAULT 'provider_client_secret' CHECK(secret_purpose='provider_client_secret'),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allow_signup BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(realm_id,id,issuer),
    FOREIGN KEY(secret_id,secret_plane,secret_purpose) REFERENCES encrypted_secret_records(id,plane,purpose) ON DELETE RESTRICT
    , FOREIGN KEY(secret_id,realm_id) REFERENCES encrypted_secret_records(id,realm_id) ON DELETE RESTRICT
    , UNIQUE(realm_id,id)
);
CREATE TABLE realm_external_identities (
    id TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    realm_user_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    UNIQUE(realm_id,provider_id,issuer,subject),
    UNIQUE(realm_id,realm_user_id,id),
    FOREIGN KEY(realm_id,provider_id,issuer) REFERENCES realm_login_providers(realm_id,id,issuer) ON DELETE RESTRICT,
    FOREIGN KEY (realm_id,realm_user_id) REFERENCES realm_users(realm_id,id) ON DELETE RESTRICT
);
ALTER TABLE realm_user_sessions DROP CONSTRAINT realm_user_sessions_authentication_method_check;
ALTER TABLE realm_user_sessions ADD CONSTRAINT realm_user_sessions_authentication_method_check
    CHECK(authentication_method IN ('password', 'oidc'));
ALTER TABLE realm_user_sessions ADD COLUMN external_identity_id TEXT;
ALTER TABLE realm_user_sessions ADD COLUMN amr TEXT[] NOT NULL DEFAULT ARRAY['pwd'];
ALTER TABLE realm_user_sessions ADD COLUMN assurance TEXT NOT NULL DEFAULT 'single_factor' CHECK(assurance IN ('single_factor'));
ALTER TABLE realm_user_sessions ADD CONSTRAINT realm_user_sessions_method_evidence CHECK(
    (authentication_method='oidc' AND external_identity_id IS NOT NULL AND amr=ARRAY['oidc'])
    OR (authentication_method<>'oidc' AND external_identity_id IS NULL AND amr=ARRAY['pwd']));
ALTER TABLE realm_user_sessions ADD CONSTRAINT realm_user_sessions_external_owner
    FOREIGN KEY(realm_id,realm_user_id,external_identity_id) REFERENCES realm_external_identities(realm_id,realm_user_id,id) ON DELETE RESTRICT;
CREATE TABLE realm_authentication_transactions (
    id TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    provider_id TEXT NOT NULL,
    provider_revision BIGINT NOT NULL,
    state_verifier BYTEA NOT NULL UNIQUE CHECK(octet_length(state_verifier)=32),
    browser_verifier BYTEA NOT NULL CHECK(octet_length(browser_verifier)=32),
    intent TEXT NOT NULL CHECK(intent IN ('login','link','signup')),
    realm_user_id TEXT,
    session_id TEXT,
    interaction_id TEXT,
    tenant_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK(expires_at>created_at),
    CHECK((intent='link')=(realm_user_id IS NOT NULL AND session_id IS NOT NULL)),
    CHECK(intent='link' OR (realm_user_id IS NULL AND session_id IS NULL)),
    FOREIGN KEY(realm_id,provider_id) REFERENCES realm_login_providers(realm_id,id) ON DELETE RESTRICT,
    FOREIGN KEY (realm_id,realm_user_id) REFERENCES realm_users(realm_id,id) ON DELETE RESTRICT
);
CREATE INDEX realm_authentication_expiry ON realm_authentication_transactions(expires_at,id);
CREATE INDEX realm_external_identity_user ON realm_external_identities(realm_id,realm_user_id) WHERE revoked_at IS NULL;

CREATE FUNCTION preserve_realm_provider_identity() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.issuer,NEW.client_id,NEW.realm_id) IS DISTINCT FROM
       (OLD.id,OLD.issuer,OLD.client_id,OLD.realm_id) THEN
        RAISE EXCEPTION 'Provider identity is immutable' USING ERRCODE='23514';
    END IF;
    IF OLD.enabled AND NOT NEW.enabled THEN
        UPDATE realm_user_sessions SET revoked_at=COALESCE(revoked_at,NOW()), revocation_reason='administrative'
        WHERE external_identity_id IN (SELECT id FROM realm_external_identities WHERE provider_id=OLD.id);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER preserve_realm_provider BEFORE UPDATE ON realm_login_providers
    FOR EACH ROW EXECUTE FUNCTION preserve_realm_provider_identity();
CREATE FUNCTION revoke_realm_linked_sessions() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.realm_user_id,NEW.provider_id,NEW.issuer,NEW.subject,NEW.realm_id) IS DISTINCT FROM
       (OLD.id,OLD.realm_user_id,OLD.provider_id,OLD.issuer,OLD.subject,OLD.realm_id) THEN
        RAISE EXCEPTION 'External identity ownership is immutable' USING ERRCODE='23514';
    END IF;
    IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        UPDATE realm_user_sessions SET revoked_at=COALESCE(revoked_at,NOW()), revocation_reason='credential_change'
        WHERE external_identity_id=OLD.id;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER revoke_realm_linked_sessions AFTER UPDATE ON realm_external_identities
    FOR EACH ROW EXECUTE FUNCTION revoke_realm_linked_sessions();

-- Link transactions cannot borrow another subject's session, even through direct SQL.
ALTER TABLE user_sessions ADD CONSTRAINT management_session_subject_key UNIQUE(user_id,id);
ALTER TABLE management_authentication_transactions ADD CONSTRAINT management_link_session_owner
    FOREIGN KEY(user_id,session_id) REFERENCES user_sessions(user_id,id) ON DELETE RESTRICT;
ALTER TABLE management_authentication_transactions ADD CONSTRAINT management_no_realm_interaction CHECK(interaction_id IS NULL);
ALTER TABLE realm_authentication_transactions ADD CONSTRAINT realm_link_session_owner
    FOREIGN KEY(realm_id,realm_user_id,session_id) REFERENCES realm_user_sessions(realm_id,realm_user_id,id) ON DELETE RESTRICT;
ALTER TABLE authorization_interactions ADD CONSTRAINT interaction_realm_id_key UNIQUE(realm_id,id);
ALTER TABLE realm_authentication_transactions ADD CONSTRAINT realm_login_interaction
    FOREIGN KEY(realm_id,interaction_id) REFERENCES authorization_interactions(realm_id,id) ON DELETE RESTRICT;
ALTER TABLE realm_authentication_transactions ADD CONSTRAINT realm_no_tenant CHECK(tenant_name IS NULL);
CREATE TABLE realm_account_notifications (
    id TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL,
    realm_user_id TEXT NOT NULL,
    source_key TEXT NOT NULL CHECK(source_key='password_setup'),
    lifecycle TEXT NOT NULL CHECK(lifecycle IN ('active','resolved')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    read_at TIMESTAMPTZ,
    UNIQUE(realm_id,realm_user_id,source_key),
    FOREIGN KEY(realm_id,realm_user_id) REFERENCES realm_users(realm_id,id) ON DELETE RESTRICT
);

-- One method-evidence predicate used by session resolution and online OAuth validation.
CREATE FUNCTION realm_session_method_live(session_id TEXT, at_time TIMESTAMPTZ) RETURNS BOOLEAN LANGUAGE SQL STABLE AS $$
SELECT COALESCE((SELECT CASE s.authentication_method
    WHEN 'password' THEN u.local_password_allowed AND r.local_password_allowed AND EXISTS(
        SELECT 1 FROM realm_user_credentials c WHERE c.realm_id=s.realm_id AND c.realm_user_id=s.realm_user_id
        AND c.status='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>at_time))
    WHEN 'oidc' THEN EXISTS(SELECT 1 FROM realm_external_identities e JOIN realm_login_providers p
        ON p.realm_id=e.realm_id AND p.id=e.provider_id AND p.issuer=e.issuer
        WHERE e.realm_id=s.realm_id AND e.realm_user_id=s.realm_user_id AND e.id=s.external_identity_id
        AND e.revoked_at IS NULL AND p.enabled)
    ELSE FALSE END FROM realm_user_sessions s JOIN realm_users u ON u.realm_id=s.realm_id AND u.id=s.realm_user_id
    JOIN realms r ON r.id=s.realm_id WHERE s.id=session_id),FALSE)
$$;
CREATE FUNCTION management_session_method_live(session_id TEXT, at_time TIMESTAMPTZ) RETURNS BOOLEAN LANGUAGE SQL STABLE AS $$
SELECT COALESCE((SELECT CASE WHEN s.authentication_method IN ('password','bootstrap') THEN u.local_password_allowed
    WHEN s.authentication_method='oidc' THEN EXISTS(SELECT 1 FROM management_external_identities e
        JOIN management_login_providers p ON p.id=e.provider_id AND p.issuer=e.issuer
        WHERE e.user_id=s.user_id AND e.id=s.external_identity_id AND e.revoked_at IS NULL AND p.enabled)
    ELSE FALSE END FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=session_id),FALSE)
$$;

CREATE FUNCTION realm_user_has_login_method(realm TEXT, subject TEXT, at_time TIMESTAMPTZ) RETURNS BOOLEAN LANGUAGE SQL STABLE AS $$
SELECT COALESCE((SELECT (u.local_password_allowed AND r.local_password_allowed AND EXISTS(
    SELECT 1 FROM realm_user_credentials c WHERE c.realm_id=u.realm_id AND c.realm_user_id=u.id
    AND c.status='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>at_time)))
    OR EXISTS(SELECT 1 FROM realm_external_identities e JOIN realm_login_providers p
        ON p.realm_id=e.realm_id AND p.id=e.provider_id AND p.issuer=e.issuer
        WHERE e.realm_id=u.realm_id AND e.realm_user_id=u.id AND e.revoked_at IS NULL AND p.enabled)
    FROM realm_users u JOIN realms r ON r.id=u.realm_id WHERE u.realm_id=realm AND u.id=subject),FALSE)
$$;
