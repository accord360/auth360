ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 17);
-- These updates participate in the caller's credential/session/audit transaction.
CREATE FUNCTION customer_revoke_session_grants() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.revoked AND NOT OLD.revoked THEN
  UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=NEW.identity_directory_id AND session_id=NEW.id AND NOT revoked;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_session_grant_invalidation AFTER UPDATE ON customer_user_sessions FOR EACH ROW EXECUTE FUNCTION customer_revoke_session_grants();
CREATE FUNCTION customer_revoke_user_grants() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.security_revision<>OLD.security_revision OR (NEW.status<>'active' AND NEW.status<>OLD.status) THEN
  UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=NEW.identity_directory_id AND user_id=NEW.id AND NOT revoked;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_user_grant_invalidation AFTER UPDATE ON customer_users FOR EACH ROW EXECUTE FUNCTION customer_revoke_user_grants();
UPDATE customer_installation SET schema_version=17;
