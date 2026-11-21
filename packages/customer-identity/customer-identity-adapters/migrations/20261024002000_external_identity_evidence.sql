ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 21);
CREATE TABLE customer_identity_providers (
 identity_directory_id UUID NOT NULL REFERENCES identity_directories(id), id UUID NOT NULL,
 name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 200),
 kind TEXT NOT NULL CHECK(kind IN ('google','microsoft','oidc')),
 issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
 client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 512),
 authorization_endpoint TEXT NOT NULL, token_endpoint TEXT NOT NULL, jwks_uri TEXT NOT NULL,
 enabled BOOLEAN NOT NULL DEFAULT FALSE, retired BOOLEAN NOT NULL DEFAULT FALSE,
 secret_version UUID, encrypted_secret BYTEA, custody_backend TEXT,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 CHECK((secret_version IS NULL AND encrypted_secret IS NULL AND custody_backend IS NULL) OR (secret_version IS NOT NULL AND encrypted_secret IS NOT NULL AND custody_backend IN ('local_dev','aws_kms'))),
 CHECK(NOT retired OR (NOT enabled AND encrypted_secret IS NULL))
);
CREATE TABLE customer_external_links (
 identity_directory_id UUID NOT NULL,id UUID NOT NULL,user_id UUID NOT NULL,provider_id UUID NOT NULL,
 issuer TEXT NOT NULL,subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 512),active BOOLEAN NOT NULL DEFAULT TRUE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),UNIQUE(identity_directory_id,provider_id,issuer,subject),
 UNIQUE(identity_directory_id,id,user_id,provider_id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,provider_id) REFERENCES customer_identity_providers(identity_directory_id,id)
);
CREATE TABLE customer_external_transactions (
 identity_directory_id UUID NOT NULL,id UUID NOT NULL,provider_id UUID NOT NULL,provider_revision BIGINT NOT NULL,policy_revision BIGINT NOT NULL,
 state_verifier BYTEA NOT NULL CHECK(octet_length(state_verifier)=32),browser_verifier BYTEA NOT NULL CHECK(octet_length(browser_verifier)=32),
 encrypted_payload BYTEA, custody_backend TEXT NOT NULL CHECK(custody_backend IN ('local_dev','aws_kms')),
 linking_user_id UUID,linking_session_id UUID,
 consumed BOOLEAN NOT NULL DEFAULT FALSE,expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,provider_id) REFERENCES customer_identity_providers(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,linking_session_id,linking_user_id) REFERENCES customer_user_sessions(identity_directory_id,id,user_id),
 CHECK((linking_user_id IS NULL)=(linking_session_id IS NULL)),
 CHECK(consumed=(encrypted_payload IS NULL))
);
ALTER TABLE customer_user_sessions ADD COLUMN external_provider_id UUID;
ALTER TABLE customer_user_sessions ADD COLUMN external_link_id UUID;
ALTER TABLE customer_user_sessions ADD COLUMN provider_revision BIGINT;
ALTER TABLE customer_user_sessions ADD COLUMN link_revision BIGINT;
ALTER TABLE customer_user_sessions ADD COLUMN policy_revision BIGINT;
ALTER TABLE customer_user_sessions ADD FOREIGN KEY(identity_directory_id,external_link_id,user_id,external_provider_id) REFERENCES customer_external_links(identity_directory_id,id,user_id,provider_id);
ALTER TABLE customer_user_sessions ADD CHECK((external_provider_id IS NULL AND external_link_id IS NULL AND provider_revision IS NULL AND link_revision IS NULL AND policy_revision IS NULL) OR (external_provider_id IS NOT NULL AND external_link_id IS NOT NULL AND provider_revision>0 AND link_revision>0 AND policy_revision>0));
CREATE INDEX customer_external_transaction_expiry ON customer_external_transactions(expires_at_seconds);
CREATE INDEX customer_external_link_user ON customer_external_links(identity_directory_id,user_id,id);
DO $$ DECLARE tab TEXT; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_identity_providers','customer_external_links','customer_external_transactions'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at()',tab || '_timestamps',tab);
 END LOOP;
END $$;
CREATE FUNCTION customer_external_link_identity() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.id,NEW.user_id,NEW.provider_id,NEW.issuer,NEW.subject) IS DISTINCT FROM (OLD.identity_directory_id,OLD.id,OLD.user_id,OLD.provider_id,OLD.issuer,OLD.subject) THEN RAISE EXCEPTION 'immutable external identity'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER customer_external_link_identity BEFORE UPDATE ON customer_external_links FOR EACH ROW EXECUTE FUNCTION customer_external_link_identity();
CREATE FUNCTION customer_provider_identity() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.id,NEW.kind,NEW.issuer,NEW.client_id) IS DISTINCT FROM (OLD.identity_directory_id,OLD.id,OLD.kind,OLD.issuer,OLD.client_id) OR (OLD.retired AND NOT NEW.retired) THEN RAISE EXCEPTION 'immutable provider identity'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER customer_provider_identity BEFORE UPDATE ON customer_identity_providers FOR EACH ROW EXECUTE FUNCTION customer_provider_identity();
UPDATE customer_installation SET schema_version=21;
