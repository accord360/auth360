-- Additive, opt-in personal connections. Existing sign-in links are never adopted.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 25);
ALTER TABLE identity_directories ADD COLUMN allow_agent_delegation BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE customer_connector_registrations (
 identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
 id UUID NOT NULL,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
 kind TEXT NOT NULL CHECK(kind='google_calendar'),
 client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 512),
 secret_ciphertext BYTEA,
 enabled BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), CHECK(NOT enabled OR secret_ciphertext IS NOT NULL)
);
CREATE TABLE customer_connections (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 connector_id UUID NOT NULL,
 upstream_subject TEXT NOT NULL CHECK(length(upstream_subject) BETWEEN 1 AND 512),
 granted_scopes TEXT[] NOT NULL CHECK(cardinality(granted_scopes)<=20),
 status TEXT NOT NULL CHECK(status IN ('ready','reconnect_required','disabled','disconnected')),
 consent_generation BIGINT NOT NULL DEFAULT 1 CHECK(consent_generation>0),
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 upstream_revocation TEXT NOT NULL DEFAULT 'none' CHECK(upstream_revocation IN ('none','pending','confirmed','unconfirmed','unsupported')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,id,user_id),
 UNIQUE(identity_directory_id,user_id,connector_id,upstream_subject),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,connector_id) REFERENCES customer_connector_registrations(identity_directory_id,id)
);
CREATE TABLE customer_connection_credentials (
 identity_directory_id UUID NOT NULL,
 connection_id UUID NOT NULL,
 user_id UUID NOT NULL,
 generation BIGINT NOT NULL CHECK(generation>0),
 access_ciphertext BYTEA NOT NULL,
 refresh_ciphertext BYTEA NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('ready','refreshing','outcome_unknown','reconnect_required','disconnected')),
 refresh_fence BIGINT NOT NULL DEFAULT 0 CHECK(refresh_fence>=0),
 refresh_started_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,connection_id),
 FOREIGN KEY(identity_directory_id,connection_id,user_id) REFERENCES customer_connections(identity_directory_id,id,user_id)
);
CREATE TABLE customer_connection_transactions (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 session_id UUID NOT NULL,
 connector_id UUID NOT NULL,
 connector_revision BIGINT NOT NULL CHECK(connector_revision>0),
 interaction_id UUID,
 state_verifier BYTEA NOT NULL CHECK(octet_length(state_verifier)=32),
 browser_verifier BYTEA NOT NULL CHECK(octet_length(browser_verifier)=32),
 proof_ciphertext BYTEA NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,session_id,user_id) REFERENCES customer_user_sessions(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,connector_id) REFERENCES customer_connector_registrations(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,interaction_id) REFERENCES customer_oauth_interactions(identity_directory_id,id)
);
CREATE TABLE customer_agents (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 client_id UUID NOT NULL,
 connector_id UUID NOT NULL,
 scope_id UUID NOT NULL,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
 audience TEXT NOT NULL CHECK(length(audience) BETWEEN 1 AND 2048),
 action TEXT NOT NULL CHECK(action='calendar.availability.read'),
 enabled BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 mapping_revision BIGINT NOT NULL DEFAULT 1 CHECK(mapping_revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,client_id),
 UNIQUE(identity_directory_id,id,client_id),
 FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,connector_id) REFERENCES customer_connector_registrations(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,scope_id) REFERENCES customer_resource_scopes(identity_directory_id,id)
);
ALTER TABLE customer_oauth_grants ADD CONSTRAINT customer_oauth_grant_owner_unique UNIQUE(identity_directory_id,id,client_id,user_id);
CREATE TABLE customer_agent_grants (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 agent_id UUID NOT NULL,
 client_id UUID NOT NULL,
 oauth_grant_id UUID NOT NULL,
 connection_id UUID NOT NULL,
 connection_generation BIGINT NOT NULL CHECK(connection_generation>0),
 security_revision BIGINT NOT NULL CHECK(security_revision>0),
 mapping_revision BIGINT NOT NULL CHECK(mapping_revision>0),
 audience TEXT NOT NULL,
 scope_name TEXT NOT NULL,
 action TEXT NOT NULL CHECK(action='calendar.availability.read'),
 created_at_seconds BIGINT NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 call_limit INTEGER NOT NULL CHECK(call_limit BETWEEN 1 AND 20),
 admitted_calls INTEGER NOT NULL DEFAULT 0 CHECK(admitted_calls>=0 AND admitted_calls<=call_limit),
 revoked BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,oauth_grant_id),
 UNIQUE(identity_directory_id,id,agent_id,user_id),
 FOREIGN KEY(identity_directory_id,oauth_grant_id,client_id,user_id) REFERENCES customer_oauth_grants(identity_directory_id,id,client_id,user_id),
 FOREIGN KEY(identity_directory_id,agent_id,client_id) REFERENCES customer_agents(identity_directory_id,id,client_id),
 FOREIGN KEY(identity_directory_id,connection_id,user_id) REFERENCES customer_connections(identity_directory_id,id,user_id),
 CHECK(expires_at_seconds>created_at_seconds AND expires_at_seconds-created_at_seconds<=86400)
);
CREATE TABLE customer_agent_executions (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 grant_id UUID NOT NULL,
 agent_id UUID NOT NULL,
 user_id UUID NOT NULL,
 operation_key TEXT NOT NULL CHECK(length(operation_key) BETWEEN 1 AND 128),
 arguments_digest BYTEA NOT NULL CHECK(octet_length(arguments_digest)=32),
 action TEXT NOT NULL CHECK(action='calendar.availability.read'),
 outcome TEXT NOT NULL CHECK(outcome IN ('admitted','succeeded','failed','outcome_unknown')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,grant_id,action,operation_key),
 FOREIGN KEY(identity_directory_id,grant_id,agent_id,user_id) REFERENCES customer_agent_grants(identity_directory_id,id,agent_id,user_id)
);
CREATE TABLE customer_connection_revocations (
 identity_directory_id UUID NOT NULL,
 connection_id UUID NOT NULL,
 user_id UUID NOT NULL,
 generation BIGINT NOT NULL CHECK(generation>0),
 credential_ciphertext BYTEA NOT NULL,
 purge_after TIMESTAMPTZ NOT NULL CHECK(purge_after<=created_at+INTERVAL '24 hours'),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,connection_id,generation),
 FOREIGN KEY(identity_directory_id,connection_id,user_id) REFERENCES customer_connections(identity_directory_id,id,user_id)
);
ALTER TABLE customer_oauth_interactions ADD COLUMN connector_id UUID;
ALTER TABLE customer_oauth_interactions ADD COLUMN connection_id UUID;
ALTER TABLE customer_oauth_interactions ADD CONSTRAINT customer_interaction_connector_fk FOREIGN KEY(identity_directory_id,connector_id) REFERENCES customer_connector_registrations(identity_directory_id,id);
ALTER TABLE customer_oauth_interactions ADD CONSTRAINT customer_interaction_connection_fk FOREIGN KEY(identity_directory_id,connection_id,user_id) REFERENCES customer_connections(identity_directory_id,id,user_id);
CREATE INDEX customer_connections_owner ON customer_connections(identity_directory_id,user_id);
CREATE INDEX customer_agent_grants_owner ON customer_agent_grants(identity_directory_id,user_id);
CREATE INDEX customer_connection_transaction_expiry ON customer_connection_transactions(expires_at_seconds);
CREATE INDEX customer_connection_revocation_expiry ON customer_connection_revocations(purge_after);
DO $$ DECLARE tab TEXT; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_connector_registrations','customer_connections','customer_connection_credentials','customer_connection_transactions','customer_agents','customer_agent_grants','customer_agent_executions','customer_connection_revocations'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at()',tab || '_timestamps',tab);
 END LOOP;
END $$;
CREATE FUNCTION customer_agent_grant_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (to_jsonb(NEW)-ARRAY['revoked','admitted_calls','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked','admitted_calls','updated_at']) OR (OLD.revoked AND NOT NEW.revoked) OR NEW.admitted_calls<OLD.admitted_calls THEN RAISE EXCEPTION 'immutable agent consent'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_agent_consent_identity BEFORE UPDATE ON customer_agent_grants FOR EACH ROW EXECUTE FUNCTION customer_agent_grant_immutable();
UPDATE customer_installation SET schema_version=25;
