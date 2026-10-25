-- MATCH SIMPLE composite FKs intentionally allow absent optional family pointers.
-- Require a subject when a family is present so NULL cannot bypass that FK.
DO $$
DECLARE invalid_rows BIGINT;
BEGIN
    SELECT count(*) INTO invalid_rows FROM issued_tokens
    WHERE refresh_family_id IS NOT NULL AND realm_user_id IS NULL;
    IF invalid_rows > 0 THEN
        RAISE EXCEPTION 'OAuth lifecycle preflight failed: issued_family_context=%. Run lifecycle-maintenance preflight and follow docs/runbooks/identity-lifecycle.md; no ownership was rewritten.', invalid_rows USING ERRCODE='23514';
    END IF;
END $$;
ALTER TABLE issued_tokens ADD CONSTRAINT issued_family_has_subject
    CHECK(refresh_family_id IS NULL OR realm_user_id IS NOT NULL) NOT VALID;
ALTER TABLE issued_tokens VALIDATE CONSTRAINT issued_family_has_subject;
