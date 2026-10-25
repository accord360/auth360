CREATE TABLE principals (
    id TEXT PRIMARY KEY CHECK (id LIKE 'usr\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind = 'user'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, id, kind),
    CHECK (
        (status = 'active' AND disabled_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL)
    )
);

CREATE INDEX principals_realm_created_idx
    ON principals (realm_id, created_at, id);
CREATE INDEX principals_realm_status_created_idx
    ON principals (realm_id, status, created_at, id);

CREATE FUNCTION reject_principal_identity_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.realm_id IS DISTINCT FROM OLD.realm_id
        OR NEW.kind IS DISTINCT FROM OLD.kind THEN
        RAISE EXCEPTION 'principal identity fields are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER principals_identity_immutable
    BEFORE UPDATE ON principals
    FOR EACH ROW EXECUTE FUNCTION reject_principal_identity_change();

CREATE TABLE users (
    principal_id TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL,
    principal_kind TEXT NOT NULL DEFAULT 'user' CHECK (principal_kind = 'user'),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 200),
    UNIQUE (realm_id, principal_id),
    FOREIGN KEY (realm_id, principal_id, principal_kind)
        REFERENCES principals(realm_id, id, kind)
        ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE user_identifiers (
    id TEXT PRIMARY KEY CHECK (id LIKE 'uid\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind = 'email'),
    value TEXT NOT NULL CHECK (value = trim(value) AND length(value) BETWEEN 3 AND 320),
    normalized_value TEXT NOT NULL
        CHECK (normalized_value = lower(normalized_value) AND length(normalized_value) BETWEEN 3 AND 320),
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, principal_id)
        REFERENCES users(realm_id, principal_id)
        ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED,
    CHECK (disabled_at IS NULL OR NOT is_primary)
);

CREATE UNIQUE INDEX user_identifiers_active_value_uq
    ON user_identifiers (realm_id, kind, normalized_value)
    WHERE disabled_at IS NULL;
CREATE UNIQUE INDEX user_identifiers_active_primary_uq
    ON user_identifiers (realm_id, principal_id)
    WHERE disabled_at IS NULL AND is_primary;
CREATE INDEX user_identifiers_user_created_idx
    ON user_identifiers (realm_id, principal_id, created_at, id);

CREATE TABLE user_password_credentials (
    id TEXT PRIMARY KEY CHECK (id LIKE 'upc\_%' ESCAPE '\'),
    realm_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, principal_id)
        REFERENCES users(realm_id, principal_id)
        ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED,
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX user_password_credentials_one_active_uq
    ON user_password_credentials (realm_id, principal_id)
    WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX user_password_credentials_user_created_idx
    ON user_password_credentials (realm_id, principal_id, created_at DESC, id DESC);

CREATE FUNCTION enforce_user_principal_subtype_from_principal() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.kind = 'user' AND NOT EXISTS (
        SELECT 1 FROM users
        WHERE realm_id = NEW.realm_id AND principal_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'user principal requires exactly one user subtype' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION enforce_user_principal_subtype_from_user() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE target_realm TEXT := COALESCE(NEW.realm_id, OLD.realm_id);
DECLARE target_principal TEXT := COALESCE(NEW.principal_id, OLD.principal_id);
BEGIN
    IF EXISTS (
        SELECT 1 FROM principals
        WHERE realm_id = target_realm AND id = target_principal AND kind = 'user'
    ) AND NOT EXISTS (
        SELECT 1 FROM users
        WHERE realm_id = target_realm AND principal_id = target_principal
    ) THEN
        RAISE EXCEPTION 'user principal requires exactly one user subtype' USING ERRCODE = '23514';
    END IF;
    RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE CONSTRAINT TRIGGER principals_require_user_subtype
    AFTER INSERT OR UPDATE ON principals
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_user_principal_subtype_from_principal();
CREATE CONSTRAINT TRIGGER users_preserve_principal_subtype
    AFTER INSERT OR UPDATE OR DELETE ON users
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_user_principal_subtype_from_user();

CREATE FUNCTION enforce_user_primary_identifier_values(target_realm TEXT, target_principal TEXT)
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE primary_count BIGINT;
BEGIN
    IF EXISTS (
        SELECT 1 FROM users
        WHERE realm_id = target_realm AND principal_id = target_principal
    ) THEN
        SELECT COUNT(*) INTO primary_count
        FROM user_identifiers
        WHERE realm_id = target_realm
          AND principal_id = target_principal
          AND disabled_at IS NULL
          AND is_primary;
        IF primary_count <> 1 THEN
            RAISE EXCEPTION 'user requires exactly one active primary identifier' USING ERRCODE = '23514';
        END IF;
    END IF;
END;
$$;

CREATE FUNCTION enforce_user_primary_identifier_from_user() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM enforce_user_primary_identifier_values(NEW.realm_id, NEW.principal_id);
    RETURN NEW;
END;
$$;

CREATE FUNCTION enforce_user_primary_identifier_from_identifier() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE target_realm TEXT := COALESCE(NEW.realm_id, OLD.realm_id);
DECLARE target_principal TEXT := COALESCE(NEW.principal_id, OLD.principal_id);
BEGIN
    PERFORM enforce_user_primary_identifier_values(target_realm, target_principal);
    RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE CONSTRAINT TRIGGER users_require_primary_identifier
    AFTER INSERT OR UPDATE ON users
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_user_primary_identifier_from_user();
CREATE CONSTRAINT TRIGGER user_identifiers_preserve_primary
    AFTER INSERT OR UPDATE OR DELETE ON user_identifiers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_user_primary_identifier_from_identifier();

UPDATE management_permissions
SET description = CASE code
    WHEN 'user_read' THEN 'Read Realm users and identifiers'
    WHEN 'user_manage' THEN 'Manage Realm user profiles, identifiers, and lifecycle'
    ELSE description
END
WHERE code IN ('user_read', 'user_manage');

INSERT INTO management_permissions(code, description) VALUES
('user_credentials_manage', 'Manage Realm user password credentials')
ON CONFLICT (code) DO UPDATE SET description = EXCLUDED.description;

INSERT INTO operator_role_permissions(role_id, permission_code) VALUES
('rol_platform_administrator', 'user_credentials_manage'),
('rol_realm_administrator', 'user_read'),
('rol_realm_administrator', 'user_manage'),
('rol_realm_administrator', 'user_credentials_manage'),
('rol_security_administrator', 'user_read'),
('rol_security_administrator', 'user_credentials_manage'),
('rol_auditor', 'user_read')
ON CONFLICT DO NOTHING;

UPDATE authorization_state
SET revision = revision + 1,
    updated_at = NOW()
WHERE singleton = TRUE;
