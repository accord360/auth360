-- Additive passkey storage. No existing identity, credential or policy is replaced.
ALTER TABLE customer_user_challenges DROP CONSTRAINT customer_user_challenges_purpose_check;
ALTER TABLE customer_user_challenges ADD CONSTRAINT customer_user_challenges_purpose_check
 CHECK(purpose IN ('activation','verification','recovery','invitation','passkey_signup','passkey_recovery'));
ALTER TABLE customer_user_challenges ADD UNIQUE(identity_directory_id,id,user_id);
ALTER TABLE identity_directories ADD COLUMN passkeys_allowed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE identity_directories ADD COLUMN passkey_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE identity_directories ADD CONSTRAINT customer_directory_passkey_policy CHECK(NOT passkey_required OR passkeys_allowed);
ALTER TABLE customer_clients ADD COLUMN passkey_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE customer_users ADD COLUMN passkey_reauthentication_required BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE customer_notification_outbox ADD COLUMN user_id UUID;
ALTER TABLE customer_notification_outbox ADD FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id);
ALTER TABLE customer_notification_outbox DROP CONSTRAINT customer_notification_outbox_purpose_check;
ALTER TABLE customer_notification_outbox ADD CONSTRAINT customer_notification_outbox_purpose_check CHECK(purpose IN ('organization_invitation','administrator_invitation','administrator_recovery','passkey_security_notice'));
ALTER TABLE customer_notification_outbox DROP CONSTRAINT customer_notification_outbox_check;
ALTER TABLE customer_notification_outbox ADD CONSTRAINT customer_notification_parent CHECK(
 (purpose='organization_invitation' AND identity_directory_id IS NOT NULL AND organization_invitation_id=id AND administrator_challenge_id IS NULL AND administrator_id IS NULL AND user_id IS NULL)
 OR (purpose IN ('administrator_invitation','administrator_recovery') AND identity_directory_id IS NULL AND organization_invitation_id IS NULL AND administrator_challenge_id=id AND administrator_id IS NOT NULL AND user_id IS NULL)
 OR (purpose='passkey_security_notice' AND identity_directory_id IS NOT NULL AND user_id IS NOT NULL AND organization_invitation_id IS NULL AND administrator_challenge_id IS NULL AND administrator_id IS NULL));
CREATE OR REPLACE VIEW customer_notification_delivery AS
SELECT o.id,o.identity_directory_id,o.organization_invitation_id,o.administrator_challenge_id,o.administrator_id,o.purpose,o.encrypted_payload,o.status,o.attempts,o.available_at_seconds,o.expires_at_seconds,o.lease_id,o.lease_expires_at_seconds,o.revision,o.created_at,o.updated_at,
 CASE WHEN o.purpose='passkey_security_notice' THEN o.user_id WHEN o.purpose='organization_invitation' THEN o.id ELSE o.administrator_id END AS subject_id,
 CASE WHEN o.purpose='passkey_security_notice' THEN true WHEN o.purpose='organization_invitation' THEN NOT i.consumed AND org.enabled AND d.status='active' AND i.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint
 ELSE NOT c.consumed AND c.security_revision=a.security_revision AND c.purpose=o.purpose AND c.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint AND ((o.purpose='administrator_invitation' AND a.status='pending') OR (o.purpose='administrator_recovery' AND a.status='active')) END AS eligible
FROM customer_notification_outbox o
LEFT JOIN customer_organization_invitations i ON (i.identity_directory_id,i.id)=(o.identity_directory_id,o.organization_invitation_id)
LEFT JOIN customer_organizations org ON (org.identity_directory_id,org.id)=(i.identity_directory_id,i.organization_id)
LEFT JOIN identity_directories d ON d.id=o.identity_directory_id
LEFT JOIN customer_administrator_challenges c ON (c.id,c.administrator_id)=(o.administrator_challenge_id,o.administrator_id)
LEFT JOIN customer_administrators a ON a.id=o.administrator_id;

CREATE TABLE customer_passkey_rp (
 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK(singleton),
 rp_id TEXT NOT NULL CHECK(length(rp_id) BETWEEN 1 AND 253),
 allowed_origins JSONB NOT NULL CHECK(jsonb_typeof(allowed_origins)='array' AND jsonb_array_length(allowed_origins) BETWEEN 1 AND 8),
 proof_key_binding BYTEA NOT NULL CHECK(octet_length(proof_key_binding)=32),
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE customer_passkey_users (
 identity_directory_id UUID NOT NULL,
 user_id UUID NOT NULL,
 user_handle UUID NOT NULL UNIQUE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,user_id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE TABLE customer_passkeys (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 credential_id BYTEA NOT NULL UNIQUE CHECK(octet_length(credential_id) BETWEEN 1 AND 1024),
 public_credential BYTEA NOT NULL CHECK(octet_length(public_credential) BETWEEN 1 AND 65536),
 name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 80 AND octet_length(name)<=320),
 status TEXT NOT NULL CHECK(status IN ('staged','active','revoked')),
 counter BIGINT NOT NULL CHECK(counter BETWEEN 0 AND 4294967295),
 backup_eligible BOOLEAN NOT NULL,
 backup_state BOOLEAN NOT NULL,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 last_used_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_passkey_users(identity_directory_id,user_id),
 CHECK(NOT backup_state OR backup_eligible)
);
CREATE INDEX customer_passkey_owner ON customer_passkeys(identity_directory_id,user_id,id) WHERE status<>'revoked';

-- Verification and enrollment/recovery grants are not normal sessions.
CREATE TABLE customer_passkey_flows (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose IN ('signup','enrollment','management','recovery','kit_rotation')),
 target_id UUID NOT NULL,
 target_revision BIGINT CHECK(target_revision>0),
 credential_name TEXT CHECK(credential_name IS NULL OR (length(btrim(credential_name)) BETWEEN 1 AND 80 AND octet_length(credential_name)<=320)),
 token_verifier BYTEA NOT NULL CHECK(octet_length(token_verifier)=32),
 browser_verifier BYTEA NOT NULL CHECK(octet_length(browser_verifier)=32),
 security_revision BIGINT NOT NULL CHECK(security_revision>0),
 policy_revision BIGINT NOT NULL CHECK(policy_revision>0),
 configuration_revision BIGINT NOT NULL CHECK(configuration_revision>0),
 phase TEXT NOT NULL CHECK(phase IN ('email_pending','reauth_pending','authorized','credential_staged','completed','expired')),
 staged_passkey_id UUID,
 recovery_kit_id UUID,
 email_challenge_id UUID,
 source_code_id UUID,
 source_session_id UUID,
 source_passkey_id UUID,
 source_passkey_revision BIGINT CHECK(source_passkey_revision>0),
 action TEXT CHECK(action IN ('add_backup','rename','remove','rotate_kit')),
 issued_at_seconds BIGINT NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,source_passkey_id,user_id) REFERENCES customer_passkeys(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,source_session_id,user_id) REFERENCES customer_user_sessions(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,staged_passkey_id,user_id) REFERENCES customer_passkeys(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,email_challenge_id,user_id) REFERENCES customer_user_challenges(identity_directory_id,id,user_id),
 CHECK(expires_at_seconds>issued_at_seconds AND expires_at_seconds-issued_at_seconds<=1800)
);
CREATE INDEX customer_passkey_flow_expiry ON customer_passkey_flows(expires_at_seconds) WHERE phase NOT IN ('completed','expired');
CREATE TABLE customer_passkey_ceremonies (
 identity_directory_id UUID NOT NULL REFERENCES identity_directories(id),
 id UUID NOT NULL,
 user_id UUID,
 purpose TEXT NOT NULL CHECK(purpose IN ('signup','enrollment','authentication','management','recovery')),
 target_id UUID NOT NULL,
 browser_verifier BYTEA NOT NULL CHECK(octet_length(browser_verifier)=32),
 security_revision BIGINT NOT NULL CHECK(security_revision>0),
 policy_revision BIGINT NOT NULL CHECK(policy_revision>0),
 configuration_revision BIGINT NOT NULL CHECK(configuration_revision>0),
 credential_revisions JSONB NOT NULL CHECK(jsonb_typeof(credential_revisions)='object'),
 server_state BYTEA,
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 issued_at_seconds BIGINT NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_passkey_users(identity_directory_id,user_id),
 CHECK(consumed=(server_state IS NULL)),
 CHECK(server_state IS NULL OR octet_length(server_state) BETWEEN 1 AND 65536),
 CHECK(expires_at_seconds>issued_at_seconds AND expires_at_seconds-issued_at_seconds<=300)
);
CREATE INDEX customer_passkey_ceremony_expiry ON customer_passkey_ceremonies(expires_at_seconds);
CREATE INDEX customer_passkey_ceremony_browser ON customer_passkey_ceremonies(identity_directory_id,browser_verifier,purpose) WHERE NOT consumed;

CREATE TABLE customer_passkey_recovery_kits (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('staged','active','revoked')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,user_id) REFERENCES customer_users(identity_directory_id,id)
);
CREATE UNIQUE INDEX customer_passkey_current_kit ON customer_passkey_recovery_kits(identity_directory_id,user_id) WHERE status='active';
CREATE TABLE customer_passkey_recovery_codes (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 user_id UUID NOT NULL,
 kit_id UUID NOT NULL,
 code_verifier BYTEA NOT NULL CHECK(octet_length(code_verifier)=32),
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 reserved_flow_id UUID,
 reserved_until_seconds BIGINT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id), UNIQUE(identity_directory_id,id,user_id),
 UNIQUE(identity_directory_id,kit_id,code_verifier),
 FOREIGN KEY(identity_directory_id,kit_id,user_id) REFERENCES customer_passkey_recovery_kits(identity_directory_id,id,user_id),
 FOREIGN KEY(identity_directory_id,reserved_flow_id,user_id) REFERENCES customer_passkey_flows(identity_directory_id,id,user_id),
 CHECK((reserved_flow_id IS NULL)=(reserved_until_seconds IS NULL))
);
ALTER TABLE customer_passkey_flows ADD FOREIGN KEY(identity_directory_id,recovery_kit_id,user_id) REFERENCES customer_passkey_recovery_kits(identity_directory_id,id,user_id);
ALTER TABLE customer_passkey_flows ADD FOREIGN KEY(identity_directory_id,source_code_id,user_id) REFERENCES customer_passkey_recovery_codes(identity_directory_id,id,user_id);

ALTER TABLE customer_user_sessions ADD COLUMN passkey_credential_id UUID;
ALTER TABLE customer_user_sessions ADD COLUMN passkey_revision BIGINT;
ALTER TABLE customer_user_sessions ADD COLUMN passkey_policy_revision BIGINT;
ALTER TABLE customer_user_sessions ADD FOREIGN KEY(identity_directory_id,passkey_credential_id,user_id) REFERENCES customer_passkeys(identity_directory_id,id,user_id);
ALTER TABLE customer_user_sessions ADD CONSTRAINT customer_session_passkey_evidence CHECK(
 (passkey_credential_id IS NULL AND passkey_revision IS NULL AND passkey_policy_revision IS NULL)
 OR (passkey_credential_id IS NOT NULL AND passkey_revision IS NOT NULL AND passkey_revision>0
 AND passkey_policy_revision IS NOT NULL AND passkey_policy_revision>0 AND external_provider_id IS NULL));

CREATE FUNCTION customer_passkey_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.id,NEW.user_id,NEW.credential_id,NEW.backup_eligible)
  IS DISTINCT FROM (OLD.identity_directory_id,OLD.id,OLD.user_id,OLD.credential_id,OLD.backup_eligible)
  OR (OLD.status='revoked' AND NEW.status<>'revoked') OR NEW.counter<OLD.counter
 THEN RAISE EXCEPTION 'immutable passkey identity or state'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_passkey_identity BEFORE UPDATE ON customer_passkeys FOR EACH ROW EXECUTE FUNCTION customer_passkey_immutable();
CREATE FUNCTION customer_passkey_user_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.user_id,NEW.user_handle) IS DISTINCT FROM (OLD.identity_directory_id,OLD.user_id,OLD.user_handle)
 THEN RAISE EXCEPTION 'immutable passkey user handle'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_passkey_user_identity BEFORE UPDATE ON customer_passkey_users FOR EACH ROW EXECUTE FUNCTION customer_passkey_user_immutable();
CREATE FUNCTION customer_passkey_ceremony_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.id,NEW.user_id,NEW.purpose,NEW.target_id,NEW.browser_verifier,NEW.security_revision,NEW.policy_revision,NEW.configuration_revision,NEW.credential_revisions,NEW.issued_at_seconds,NEW.expires_at_seconds)
  IS DISTINCT FROM (OLD.identity_directory_id,OLD.id,OLD.user_id,OLD.purpose,OLD.target_id,OLD.browser_verifier,OLD.security_revision,OLD.policy_revision,OLD.configuration_revision,OLD.credential_revisions,OLD.issued_at_seconds,OLD.expires_at_seconds)
  OR (OLD.consumed AND NOT NEW.consumed) OR (NEW.server_state IS NOT NULL AND NEW.server_state IS DISTINCT FROM OLD.server_state)
 THEN RAISE EXCEPTION 'immutable passkey ceremony binding'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_passkey_ceremony_identity BEFORE UPDATE ON customer_passkey_ceremonies FOR EACH ROW EXECUTE FUNCTION customer_passkey_ceremony_immutable();
CREATE FUNCTION customer_passkey_flow_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.id,NEW.user_id,NEW.purpose,NEW.target_id,NEW.browser_verifier,NEW.security_revision,NEW.policy_revision,NEW.configuration_revision,NEW.source_session_id,NEW.source_passkey_id,NEW.source_passkey_revision,NEW.action,NEW.target_revision,NEW.source_code_id,NEW.email_challenge_id,NEW.issued_at_seconds,NEW.expires_at_seconds)
  IS DISTINCT FROM (OLD.identity_directory_id,OLD.id,OLD.user_id,OLD.purpose,OLD.target_id,OLD.browser_verifier,OLD.security_revision,OLD.policy_revision,OLD.configuration_revision,OLD.source_session_id,OLD.source_passkey_id,OLD.source_passkey_revision,OLD.action,OLD.target_revision,OLD.source_code_id,OLD.email_challenge_id,OLD.issued_at_seconds,OLD.expires_at_seconds)
  OR (OLD.purpose='management' AND NEW.credential_name IS DISTINCT FROM OLD.credential_name)
  OR (OLD.phase IN ('completed','expired') AND NEW.phase<>OLD.phase)
 THEN RAISE EXCEPTION 'immutable passkey flow binding'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_passkey_flow_identity BEFORE UPDATE ON customer_passkey_flows FOR EACH ROW EXECUTE FUNCTION customer_passkey_flow_immutable();
CREATE FUNCTION customer_passkey_code_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.identity_directory_id,NEW.id,NEW.user_id,NEW.kit_id,NEW.code_verifier)
  IS DISTINCT FROM (OLD.identity_directory_id,OLD.id,OLD.user_id,OLD.kit_id,OLD.code_verifier)
  OR (OLD.consumed AND NOT NEW.consumed)
 THEN RAISE EXCEPTION 'immutable passkey recovery code'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_passkey_code_identity BEFORE UPDATE ON customer_passkey_recovery_codes FOR EACH ROW EXECUTE FUNCTION customer_passkey_code_immutable();
DO $$ DECLARE tab TEXT; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_passkey_rp','customer_passkey_users','customer_passkeys','customer_passkey_flows','customer_passkey_ceremonies','customer_passkey_recovery_kits','customer_passkey_recovery_codes'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at()',tab || '_timestamps',tab);
 END LOOP;
END $$;
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 38);
UPDATE customer_installation SET schema_version=38;
