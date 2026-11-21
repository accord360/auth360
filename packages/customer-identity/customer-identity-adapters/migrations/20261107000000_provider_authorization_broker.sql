-- Provider permissions belong to the upstream service, not generated local actions.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check
 CHECK(schema_version BETWEEN 1 AND 33);

CREATE FUNCTION customer_valid_provider_scopes(scopes TEXT[]) RETURNS BOOLEAN
LANGUAGE SQL IMMUTABLE AS $$
 SELECT cardinality(scopes) BETWEEN 1 AND 20
  AND cardinality(scopes)=(SELECT count(DISTINCT scope) FROM unnest(scopes) AS scope)
  AND coalesce((SELECT bool_and(scope IS NOT NULL AND length(scope) BETWEEN 1 AND 256
       AND scope ~ '^[!-~]+$' AND position('"' IN scope)=0 AND position(chr(92) IN scope)=0)
       FROM unnest(scopes) AS scope),false)
$$;

DROP TRIGGER customer_connector_resources ON customer_connector_registrations;
DROP FUNCTION customer_connector_resources();
ALTER TABLE customer_connector_registrations ALTER COLUMN resource_server_id DROP NOT NULL;
ALTER TABLE customer_connector_registrations ALTER COLUMN action_scope_id DROP NOT NULL;
ALTER TABLE customer_connector_registrations ALTER COLUMN owns_resource SET DEFAULT FALSE;
ALTER TABLE customer_connector_registrations DROP CONSTRAINT customer_connector_kind;
ALTER TABLE customer_connector_registrations ADD CONSTRAINT customer_connector_kind
 CHECK(kind IN ('google_calendar','google_gmail','oauth2','salesforce'));

UPDATE customer_connector_registrations SET required_scopes=array_append(required_scopes,'openid')
 WHERE kind IN ('google_calendar','google_gmail') AND NOT retired AND NOT ('openid'=ANY(required_scopes));

-- Disable historical execution authority without deleting evidence or credentials.
UPDATE customer_agent_grants SET revoked=true WHERE NOT revoked;
UPDATE customer_agent_bindings SET enabled=false,revision=revision+1 WHERE enabled;
UPDATE customer_oauth_interactions SET consumed=true,revision=revision+1
 WHERE agent_snapshot IS NOT NULL AND NOT consumed;

-- Only resources with the exact exclusive generated ownership identity are retired.
UPDATE customer_resource_scopes s SET enabled=false,retired=true,revision=s.revision+1
 FROM customer_connector_registrations c JOIN customer_resource_servers r
 ON (r.identity_directory_id,r.id)=(c.identity_directory_id,c.resource_server_id)
 WHERE (s.identity_directory_id,s.id,s.resource_server_id)=
       (c.identity_directory_id,c.action_scope_id,c.resource_server_id)
 AND c.owns_resource AND c.id=c.resource_server_id AND c.id=c.action_scope_id
 AND r.slug='connector-'||replace(c.id::text,'-','') AND NOT s.retired;
UPDATE customer_resource_servers r SET enabled=false,retired=true,revision=r.revision+1
 FROM customer_connector_registrations c
 WHERE (r.identity_directory_id,r.id)=(c.identity_directory_id,c.resource_server_id)
 AND c.owns_resource AND c.id=c.resource_server_id AND c.id=c.action_scope_id
 AND r.slug='connector-'||replace(c.id::text,'-','') AND NOT r.retired;

-- Compatible consent scope sets have independent credential generations.
ALTER TABLE customer_connections ADD COLUMN consent_scopes TEXT[];
UPDATE customer_connections c SET consent_scopes=(SELECT coalesce(array_agg(DISTINCT scope ORDER BY scope),'{}'::text[]) FROM unnest(c.granted_scopes) AS scope);
ALTER TABLE customer_connections ALTER COLUMN consent_scopes SET NOT NULL;
DO $$ DECLARE constraint_name TEXT; BEGIN
 SELECT conname INTO constraint_name FROM pg_constraint
 WHERE conrelid='customer_connections'::regclass AND contype='u'
 AND pg_get_constraintdef(oid)='UNIQUE (identity_directory_id, user_id, connector_id, upstream_subject)';
 IF constraint_name IS NOT NULL THEN EXECUTE format('ALTER TABLE customer_connections DROP CONSTRAINT %I',constraint_name); END IF;
END $$;
ALTER TABLE customer_connections ADD CONSTRAINT customer_connection_consent_scope_unique
 UNIQUE(identity_directory_id,user_id,connector_id,upstream_subject,consent_scopes);
CREATE FUNCTION customer_connection_scope_identity() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.consent_scopes IS NULL THEN SELECT array_agg(DISTINCT s ORDER BY s) INTO NEW.consent_scopes FROM unnest(NEW.granted_scopes) s; END IF;
 ELSIF NEW.consent_scopes IS DISTINCT FROM OLD.consent_scopes THEN
  RAISE EXCEPTION 'immutable provider consent scope identity';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_connection_consent_scope_identity BEFORE INSERT OR UPDATE ON customer_connections
 FOR EACH ROW EXECUTE FUNCTION customer_connection_scope_identity();

DROP TRIGGER customer_agent_initial_binding ON customer_agents;
DROP FUNCTION customer_agent_initial_binding();
ALTER TABLE customer_agents ALTER COLUMN connector_id DROP NOT NULL;
ALTER TABLE customer_agents ALTER COLUMN scope_id DROP NOT NULL;
ALTER TABLE customer_agents ALTER COLUMN audience DROP NOT NULL;
ALTER TABLE customer_agents ALTER COLUMN action DROP NOT NULL;

CREATE TABLE customer_provider_bindings (
 identity_directory_id UUID NOT NULL,
 client_id UUID NOT NULL,
 connector_id UUID NOT NULL,
 allowed_scopes TEXT[] NOT NULL CHECK(customer_valid_provider_scopes(allowed_scopes)),
 enabled BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,client_id,connector_id),
 FOREIGN KEY(identity_directory_id,client_id) REFERENCES customer_clients(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,connector_id) REFERENCES customer_connector_registrations(identity_directory_id,id)
);

CREATE TABLE customer_provider_authorizations (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 client_id UUID NOT NULL,
 connector_id UUID NOT NULL,
 connection_id UUID NOT NULL,
 connection_generation BIGINT NOT NULL CHECK(connection_generation>0),
 binding_revision BIGINT NOT NULL CHECK(binding_revision>0),
 connector_revision BIGINT NOT NULL CHECK(connector_revision>0),
 security_revision BIGINT NOT NULL CHECK(security_revision>0),
 approved_scopes TEXT[] NOT NULL CHECK(customer_valid_provider_scopes(approved_scopes)),
 oauth_grant_id UUID NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 revoked BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 UNIQUE(identity_directory_id,id,client_id,user_id),
 UNIQUE(identity_directory_id,oauth_grant_id),
 FOREIGN KEY(identity_directory_id,client_id,connector_id)
  REFERENCES customer_provider_bindings(identity_directory_id,client_id,connector_id),
 FOREIGN KEY(identity_directory_id,connection_id,user_id)
  REFERENCES customer_connections(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,oauth_grant_id,client_id,user_id)
  REFERENCES customer_oauth_grants(identity_directory_id,id,client_id,user_id)
);

CREATE TABLE customer_provider_oauth_families (
 identity_directory_id UUID NOT NULL,
 oauth_grant_id UUID NOT NULL,
 authorization_id UUID NOT NULL,
 client_id UUID NOT NULL,
 user_id UUID NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,oauth_grant_id),
 FOREIGN KEY(identity_directory_id,oauth_grant_id,client_id,user_id)
  REFERENCES customer_oauth_grants(identity_directory_id,id,client_id,user_id),
 FOREIGN KEY(identity_directory_id,authorization_id,client_id,user_id)
  REFERENCES customer_provider_authorizations(identity_directory_id,id,client_id,user_id)
);
CREATE INDEX customer_provider_authorizations_owner ON customer_provider_authorizations(identity_directory_id,user_id,id);
CREATE INDEX customer_provider_authorizations_connection ON customer_provider_authorizations(identity_directory_id,connection_id);
CREATE INDEX customer_provider_family_authorization ON customer_provider_oauth_families(identity_directory_id,authorization_id);
ALTER TABLE customer_oauth_interactions ADD COLUMN provider_snapshot JSONB;

CREATE TRIGGER customer_provider_binding_timestamps BEFORE UPDATE ON customer_provider_bindings
 FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TRIGGER customer_provider_authorization_timestamps BEFORE UPDATE ON customer_provider_authorizations
 FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TRIGGER customer_provider_family_timestamps BEFORE UPDATE ON customer_provider_oauth_families
 FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at();
CREATE TRIGGER customer_provider_family_immutable BEFORE UPDATE OR DELETE ON customer_provider_oauth_families
 FOR EACH ROW EXECUTE FUNCTION reject_customer_audit_mutation();
CREATE FUNCTION customer_provider_authorization_immutable() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN
 IF (to_jsonb(NEW)-ARRAY['revoked','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked','updated_at'])
    OR (OLD.revoked AND NOT NEW.revoked) THEN RAISE EXCEPTION 'immutable provider consent'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_provider_consent_identity BEFORE UPDATE ON customer_provider_authorizations
 FOR EACH ROW EXECUTE FUNCTION customer_provider_authorization_immutable();
UPDATE customer_installation SET schema_version=33;
