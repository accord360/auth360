-- Forward-only contextual integrity upgrade. Preflight reports counts, never identities or secrets.
DO $$
DECLARE violations TEXT;
BEGIN
    SELECT string_agg(relationship || '=' || invalid_rows::text, ', ' ORDER BY relationship)
    INTO violations FROM (
SELECT 'interaction_session_context'::text AS relationship, count(*)::bigint AS invalid_rows
FROM authorization_interactions a
WHERE a.realm_user_session_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM realm_user_sessions s WHERE (s.realm_id,s.realm_user_id,s.id)=(a.realm_id,a.realm_user_id,a.realm_user_session_id))
UNION ALL SELECT 'code_session_context',count(*) FROM authorization_codes a WHERE NOT EXISTS
 (SELECT 1 FROM realm_user_sessions s WHERE (s.realm_id,s.realm_user_id,s.id)=(a.realm_id,a.realm_user_id,a.realm_user_session_id))
UNION ALL SELECT 'family_session_context',count(*) FROM refresh_families f WHERE NOT EXISTS
 (SELECT 1 FROM realm_user_sessions s WHERE (s.realm_id,s.realm_user_id,s.id)=(f.realm_id,f.realm_user_id,f.realm_user_session_id))
UNION ALL SELECT 'refresh_family_context',count(*) FROM refresh_tokens t WHERE NOT EXISTS
 (SELECT 1 FROM refresh_families f WHERE (f.realm_id,f.id)=(t.realm_id,t.family_id))
UNION ALL SELECT 'refresh_successor_context',count(*) FROM refresh_tokens t WHERE t.replaced_by_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM refresh_tokens n WHERE (n.realm_id,n.family_id,n.id)=(t.realm_id,t.family_id,t.replaced_by_id))
UNION ALL SELECT 'issued_key_context',count(*) FROM issued_tokens t WHERE t.signing_key_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM signing_keys k WHERE (k.realm_id,k.id)=(t.realm_id,t.signing_key_id))
UNION ALL SELECT 'issued_family_context',count(*) FROM issued_tokens t WHERE t.refresh_family_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM refresh_families f WHERE (f.realm_id,f.client_id,f.realm_user_id,f.id)=(t.realm_id,t.client_id,t.realm_user_id,t.refresh_family_id))

    ) findings WHERE invalid_rows > 0;
    IF violations IS NOT NULL THEN
        RAISE EXCEPTION 'OAuth lifecycle preflight failed: %. Run lifecycle-maintenance preflight and follow docs/runbooks/identity-lifecycle.md; no ownership was rewritten.', violations USING ERRCODE='23514';
    END IF;
END $$;

ALTER TABLE realm_user_sessions ADD CONSTRAINT realm_session_context_key UNIQUE(realm_id,realm_user_id,id);
ALTER TABLE refresh_families ADD CONSTRAINT refresh_family_realm_key UNIQUE(realm_id,id);
ALTER TABLE refresh_families ADD CONSTRAINT refresh_family_subject_key UNIQUE(realm_id,client_id,realm_user_id,id);
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_token_lineage_key UNIQUE(realm_id,family_id,id);

ALTER TABLE authorization_interactions DROP CONSTRAINT authorization_interactions_realm_user_session_id_fkey;
ALTER TABLE authorization_interactions ADD CONSTRAINT interaction_session_has_subject CHECK(realm_user_session_id IS NULL OR realm_user_id IS NOT NULL) NOT VALID;
ALTER TABLE authorization_interactions ADD CONSTRAINT interaction_session_context FOREIGN KEY(realm_id,realm_user_id,realm_user_session_id) REFERENCES realm_user_sessions(realm_id,realm_user_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE authorization_codes DROP CONSTRAINT authorization_codes_realm_user_session_id_fkey;
ALTER TABLE authorization_codes ADD CONSTRAINT code_session_context FOREIGN KEY(realm_id,realm_user_id,realm_user_session_id) REFERENCES realm_user_sessions(realm_id,realm_user_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE refresh_families DROP CONSTRAINT refresh_families_realm_user_session_id_fkey;
ALTER TABLE refresh_families ADD CONSTRAINT family_session_context FOREIGN KEY(realm_id,realm_user_id,realm_user_session_id) REFERENCES realm_user_sessions(realm_id,realm_user_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_family_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_family_context FOREIGN KEY(realm_id,family_id) REFERENCES refresh_families(realm_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_replaced_by_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_successor_context FOREIGN KEY(realm_id,family_id,replaced_by_id) REFERENCES refresh_tokens(realm_id,family_id,id) ON DELETE SET NULL(replaced_by_id) NOT VALID;
ALTER TABLE issued_tokens DROP CONSTRAINT issued_tokens_signing_key_id_fkey;
ALTER TABLE issued_tokens ADD CONSTRAINT issued_key_context FOREIGN KEY(realm_id,signing_key_id) REFERENCES signing_keys(realm_id,id) ON DELETE SET NULL(signing_key_id) NOT VALID;
ALTER TABLE issued_tokens DROP CONSTRAINT issued_tokens_refresh_family_id_fkey;
ALTER TABLE issued_tokens ADD CONSTRAINT issued_family_context FOREIGN KEY(realm_id,client_id,realm_user_id,refresh_family_id) REFERENCES refresh_families(realm_id,client_id,realm_user_id,id) ON DELETE SET NULL(refresh_family_id) NOT VALID;

ALTER TABLE authorization_interactions VALIDATE CONSTRAINT interaction_session_has_subject;
ALTER TABLE authorization_interactions VALIDATE CONSTRAINT interaction_session_context;
ALTER TABLE authorization_codes VALIDATE CONSTRAINT code_session_context;
ALTER TABLE refresh_families VALIDATE CONSTRAINT family_session_context;
ALTER TABLE refresh_tokens VALIDATE CONSTRAINT refresh_family_context;
ALTER TABLE refresh_tokens VALIDATE CONSTRAINT refresh_successor_context;
ALTER TABLE issued_tokens VALIDATE CONSTRAINT issued_key_context;
ALTER TABLE issued_tokens VALIDATE CONSTRAINT issued_family_context;

-- Session mutations serialize with OAuth issuance. Automatic family invalidation is also
-- enforced for administrative SQL, with no dependence on a caller remembering a sweep.
CREATE FUNCTION serialize_session_lifecycle() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM realms WHERE id=NEW.realm_id FOR NO KEY UPDATE;
    IF (NEW.realm_id,NEW.realm_user_id,NEW.id) IS DISTINCT FROM (OLD.realm_id,OLD.realm_user_id,OLD.id) THEN
        RAISE EXCEPTION 'Session ownership is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER session_lifecycle_serialize BEFORE UPDATE ON realm_user_sessions
    FOR EACH ROW EXECUTE FUNCTION serialize_session_lifecycle();
CREATE FUNCTION invalidate_session_refresh_families() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revoked_at IS NOT NULL OR NEW.expires_at<=NOW() OR NEW.security_revision IS DISTINCT FROM OLD.security_revision THEN
        UPDATE refresh_families SET status='revoked',revoked_at=NOW(),revocation_reason='session_revoked'
        WHERE realm_id=NEW.realm_id AND realm_user_session_id=NEW.id AND status='active';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER session_refresh_invalidation AFTER UPDATE ON realm_user_sessions
    FOR EACH ROW EXECUTE FUNCTION invalidate_session_refresh_families();

-- Direct lifecycle/security-revision changes invalidate existing sessions and families too.
CREATE FUNCTION invalidate_user_refresh_authorization() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'active' OR NEW.security_revision IS DISTINCT FROM OLD.security_revision THEN
        UPDATE realm_user_sessions
        SET revoked_at=NOW(),revocation_reason=CASE WHEN NEW.status='active' THEN 'credential_change' ELSE 'lifecycle_change' END
        WHERE realm_id=NEW.realm_id AND realm_user_id=NEW.id AND revoked_at IS NULL;
        UPDATE refresh_families SET status='revoked',revoked_at=NOW(),revocation_reason='lifecycle_change'
        WHERE realm_id=NEW.realm_id AND realm_user_id=NEW.id AND status='active';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER user_refresh_invalidation AFTER UPDATE ON realm_users
    FOR EACH ROW EXECUTE FUNCTION invalidate_user_refresh_authorization();

CREATE TABLE identity_cleanup_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK(singleton),
    mode TEXT NOT NULL DEFAULT 'disabled' CHECK(mode IN ('disabled','dry_run','apply')),
    next_class INTEGER NOT NULL DEFAULT 0 CHECK(next_class>=0),
    last_attempt_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_error_at TIMESTAMPTZ,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK(consecutive_failures>=0),
    last_report JSONB NOT NULL DEFAULT '{}'::jsonb
);
INSERT INTO identity_cleanup_state(singleton) VALUES(TRUE);
CREATE INDEX lifecycle_refresh_expiry_idx ON refresh_tokens(family_id,expires_at DESC);
CREATE INDEX lifecycle_family_session_idx ON refresh_families(realm_id,client_id,realm_user_session_id);
CREATE INDEX lifecycle_issued_family_expiry_idx ON issued_tokens(refresh_family_id,access_token_expires_at DESC);
CREATE INDEX lifecycle_interaction_expiry_idx ON authorization_interactions(expires_at,id);
CREATE INDEX lifecycle_code_expiry_idx ON authorization_codes(expires_at,id);
CREATE INDEX lifecycle_signup_expiry_idx ON pending_user_signups(expires_at,id);
CREATE INDEX lifecycle_recovery_expiry_idx ON realm_credential_recoveries(expires_at,id);
CREATE INDEX lifecycle_invitation_expiry_idx ON tenant_invitations(expires_at,id);
CREATE INDEX lifecycle_management_session_expiry_idx ON user_sessions(expires_at,id);
CREATE INDEX lifecycle_realm_session_expiry_idx ON realm_user_sessions(expires_at,id);
CREATE INDEX lifecycle_user_attempt_expiry_idx ON user_auth_attempts(window_started_at);
CREATE INDEX lifecycle_signup_attempt_expiry_idx ON user_signup_attempts(window_started_at);
CREATE INDEX lifecycle_realm_attempt_expiry_idx ON realm_user_auth_attempts(window_started_at);
