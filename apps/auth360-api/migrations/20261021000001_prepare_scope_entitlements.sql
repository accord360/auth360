-- Expand only. Existing Realm data remains available for the reviewed cutover.
ALTER TABLE realms ADD COLUMN scope_authorization_model TEXT NOT NULL DEFAULT 'pending'
    CHECK (scope_authorization_model IN ('pending', 'active'));
ALTER TABLE realms ALTER COLUMN scope_authorization_model SET DEFAULT 'active';

ALTER TABLE resource_servers ADD COLUMN slug TEXT NULL
    CHECK (slug ~ '^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$');
CREATE UNIQUE INDEX resource_servers_realm_slug_key ON resource_servers(realm_id, slug);

CREATE TABLE realm_role_scope_mappings (
    realm_id TEXT NOT NULL,
    realm_role_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    PRIMARY KEY (realm_id, realm_role_id, scope_id),
    FOREIGN KEY (realm_id, realm_role_id) REFERENCES realm_roles(realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, scope_id) REFERENCES scopes(realm_id, id) ON DELETE RESTRICT
);
CREATE INDEX realm_role_scope_scope_idx ON realm_role_scope_mappings(realm_id, scope_id);

-- Snapshots contain public identifiers and original audience bindings, never tokens.
-- Deleted IDs deliberately remain in historical JSON rather than rebinding by name.
ALTER TABLE authorization_interactions ADD COLUMN scope_bindings JSONB NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(scope_bindings) = 'array');
ALTER TABLE authorization_codes ADD COLUMN scope_bindings JSONB NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(scope_bindings) = 'array');
ALTER TABLE refresh_families ADD COLUMN scope_bindings JSONB NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(scope_bindings) = 'array');
ALTER TABLE issued_tokens ADD COLUMN authz_model TEXT NULL;

CREATE TABLE scope_model_cutovers (
    realm_id TEXT PRIMARY KEY REFERENCES realms(id) ON DELETE CASCADE,
    manifest_digest TEXT NOT NULL,
    configuration_digest TEXT NOT NULL,
    assignment_snapshot JSONB NOT NULL,
    activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE scope_model_finalizations (
    version INTEGER PRIMARY KEY CHECK (version = 1),
    finalized_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE FUNCTION preserve_scope_wire_identity() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'resource_servers' THEN
        IF OLD.slug IS NOT NULL AND NEW.slug IS DISTINCT FROM OLD.slug THEN
            RAISE EXCEPTION 'resource slug is immutable' USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.name IS DISTINCT FROM OLD.name THEN
        RAISE EXCEPTION 'scope name is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER resource_slug_immutable BEFORE UPDATE ON resource_servers
    FOR EACH ROW EXECUTE FUNCTION preserve_scope_wire_identity();
CREATE TRIGGER scope_name_immutable BEFORE UPDATE ON scopes
    FOR EACH ROW EXECUTE FUNCTION preserve_scope_wire_identity();

-- Serialize issuance and all entitlement/configuration mutations on their Realm.
-- Database triggers also cover administrative writes made outside the HTTP API.
CREATE FUNCTION serialize_scope_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE affected_realm TEXT;
BEGIN
    affected_realm := CASE WHEN TG_OP = 'DELETE' THEN OLD.realm_id ELSE NEW.realm_id END;
    PERFORM 1 FROM realms WHERE id = affected_realm FOR UPDATE;
    IF TG_OP = 'UPDATE' AND NEW.realm_id IS DISTINCT FROM OLD.realm_id THEN
        RAISE EXCEPTION 'Realm ownership is immutable' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END;
$$;
DO $$
DECLARE table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'resource_servers', 'scopes', 'realm_roles', 'realm_role_scope_mappings',
        'realm_users', 'realm_groups', 'realm_user_role_mappings',
        'realm_group_role_mappings', 'realm_group_user_mappings',
        'oauth_clients', 'client_scope_mappings', 'client_user_mappings',
        'client_group_mappings'
    ] LOOP
        EXECUTE format('CREATE TRIGGER scope_authority_serialize BEFORE INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION serialize_scope_authority()', table_name);
    END LOOP;
END;
$$;
