ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 13);

-- Browser bindings contain verifier-only material. Authentication fixes both owner and session.
CREATE TABLE customer_oauth_interactions (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 client_id UUID NOT NULL,
 binding_verifier BYTEA NOT NULL CHECK(octet_length(binding_verifier)=32),
 csrf_verifier BYTEA NOT NULL CHECK(octet_length(csrf_verifier)=32),
 redirect_uri TEXT NOT NULL CHECK(length(redirect_uri)<=2048),
 state TEXT CHECK(length(state)<=2048),
 nonce TEXT CHECK(length(nonce)<=512),
 pkce_challenge TEXT NOT NULL CHECK(pkce_challenge ~ '^[A-Za-z0-9_-]{43}$'),
 scope_ids UUID[] NOT NULL CHECK(cardinality(scope_ids)<=100),
 oidc_scopes TEXT[] NOT NULL CHECK(oidc_scopes <@ ARRAY['openid','profile','email']::TEXT[]),
 user_id UUID,
 session_id UUID,
 expires_at_seconds BIGINT NOT NULL,
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,id,client_id,user_id,session_id),
 FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,session_id,user_id) REFERENCES customer_user_sessions(identity_directory_id,id,user_id),
 CHECK((user_id IS NULL)=(session_id IS NULL))
);
CREATE TABLE customer_oauth_consents (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 interaction_id UUID NOT NULL,
 client_id UUID NOT NULL,
 user_id UUID NOT NULL,
 session_id UUID NOT NULL,
 approved BOOLEAN NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,interaction_id),
 FOREIGN KEY(identity_directory_id,interaction_id,client_id,user_id,session_id)
 REFERENCES customer_oauth_interactions(identity_directory_id,id,client_id,user_id,session_id)
);
-- One immutable grant ceiling is shared by codes, issued tokens and refresh descendants.
CREATE TABLE customer_oauth_grants (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 client_id UUID NOT NULL,
 user_id UUID,
 session_id UUID,
 security_revision BIGINT CHECK(security_revision>0),
 oidc_scopes TEXT[] NOT NULL CHECK(oidc_scopes <@ ARRAY['openid','profile','email']::TEXT[]),
 nonce TEXT CHECK(length(nonce)<=512),
 dpop_jkt TEXT CHECK(dpop_jkt ~ '^[A-Za-z0-9_-]{43}$'),
 revoked BOOLEAN NOT NULL DEFAULT FALSE,
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,id,client_id),
 FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,session_id,user_id) REFERENCES customer_user_sessions(identity_directory_id,id,user_id),
 CHECK((user_id IS NULL)=(session_id IS NULL)),
 CHECK((user_id IS NULL)=(security_revision IS NULL)),
 CHECK(user_id IS NOT NULL OR cardinality(oidc_scopes)=0)
);
CREATE TABLE customer_oauth_grant_scopes (
 identity_directory_id UUID NOT NULL,
 grant_id UUID NOT NULL,
 scope_id UUID NOT NULL,
 resource_id UUID NOT NULL,
 audience TEXT NOT NULL CHECK(length(audience)<=2048),
 qualified_name TEXT NOT NULL CHECK(length(qualified_name)<=200),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,grant_id,scope_id),
 FOREIGN KEY(identity_directory_id,grant_id) REFERENCES customer_oauth_grants(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,scope_id) REFERENCES customer_resource_scopes(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,resource_id) REFERENCES customer_resource_servers(identity_directory_id,id)
);
CREATE TABLE customer_oauth_codes (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 grant_id UUID NOT NULL,
 client_id UUID NOT NULL,
 verifier BYTEA NOT NULL CHECK(octet_length(verifier)=32),
 redirect_uri TEXT NOT NULL CHECK(length(redirect_uri)<=2048),
 pkce_challenge TEXT NOT NULL CHECK(pkce_challenge ~ '^[A-Za-z0-9_-]{43}$'),
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,verifier),
 FOREIGN KEY(identity_directory_id,grant_id,client_id) REFERENCES customer_oauth_grants(identity_directory_id,id,client_id)
);
CREATE TABLE customer_oauth_refresh_tokens (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 grant_id UUID NOT NULL,
 client_id UUID NOT NULL,
 verifier BYTEA NOT NULL CHECK(octet_length(verifier)=32),
 scope_ids UUID[] NOT NULL CHECK(cardinality(scope_ids)<=100),
 oidc_scopes TEXT[] NOT NULL CHECK(oidc_scopes <@ ARRAY['openid','profile','email']::TEXT[]),
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 successor_id UUID,
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,id,grant_id,client_id),
 UNIQUE(identity_directory_id,verifier),
 FOREIGN KEY(identity_directory_id,grant_id,client_id) REFERENCES customer_oauth_grants(identity_directory_id,id,client_id),
 FOREIGN KEY(identity_directory_id,successor_id,grant_id,client_id)
 REFERENCES customer_oauth_refresh_tokens(identity_directory_id,id,grant_id,client_id),
 CHECK(successor_id IS NULL OR (consumed AND successor_id<>id))
);
CREATE TABLE customer_oauth_access_tokens (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 grant_id UUID NOT NULL,
 client_id UUID NOT NULL,
 signing_key_id UUID NOT NULL,
 scope_ids UUID[] NOT NULL CHECK(cardinality(scope_ids)<=100),
 oidc_scopes TEXT[] NOT NULL CHECK(oidc_scopes <@ ARRAY['openid','profile','email']::TEXT[]),
 revoked BOOLEAN NOT NULL DEFAULT FALSE,
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,grant_id,client_id) REFERENCES customer_oauth_grants(identity_directory_id,id,client_id),
 FOREIGN KEY(identity_directory_id,signing_key_id) REFERENCES customer_signing_keys(identity_directory_id,id)
);
CREATE TABLE customer_dpop_replays (
 identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
 proof_digest BYTEA NOT NULL CHECK(octet_length(proof_digest)=32),
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,proof_digest)
);
CREATE INDEX customer_interaction_expiry ON customer_oauth_interactions(expires_at_seconds);
CREATE INDEX customer_grant_session ON customer_oauth_grants(identity_directory_id,session_id);
CREATE INDEX customer_refresh_family ON customer_oauth_refresh_tokens(identity_directory_id,grant_id);
CREATE INDEX customer_access_family ON customer_oauth_access_tokens(identity_directory_id,grant_id);
CREATE INDEX customer_dpop_expiry ON customer_dpop_replays(expires_at_seconds);
DO $$ DECLARE tab TEXT; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_oauth_interactions','customer_oauth_consents','customer_oauth_grants','customer_oauth_grant_scopes','customer_oauth_codes','customer_oauth_refresh_tokens','customer_oauth_access_tokens','customer_dpop_replays'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at()',tab || '_timestamps',tab);
 END LOOP;
END $$;
-- Identity, audience and method ceilings cannot expand by updating an existing grant.
CREATE FUNCTION customer_oauth_grant_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (to_jsonb(NEW)-ARRAY['revoked','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked','updated_at']) OR (OLD.revoked AND NOT NEW.revoked) THEN
 RAISE EXCEPTION 'immutable authorization grant'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER customer_oauth_grant_identity BEFORE UPDATE ON customer_oauth_grants FOR EACH ROW EXECUTE FUNCTION customer_oauth_grant_immutable();
CREATE FUNCTION customer_oauth_scope_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 RAISE EXCEPTION 'immutable authorization scope ceiling';
END $$;
CREATE TRIGGER customer_oauth_scope_identity BEFORE UPDATE ON customer_oauth_grant_scopes FOR EACH ROW EXECUTE FUNCTION customer_oauth_scope_immutable();
UPDATE customer_installation SET schema_version=13;
