-- Additive onboarding metadata. Existing effective protocol values remain authoritative; these
-- fields only retain the administrator's application intent and make concurrency explicit.
ALTER TABLE oauth_clients
    ADD COLUMN application_type TEXT NOT NULL DEFAULT 'single_page_web'
        CHECK (application_type IN ('native', 'single_page_web', 'regular_web', 'machine_to_machine')),
    ADD COLUMN config_revision BIGINT NOT NULL DEFAULT 1 CHECK (config_revision > 0);

-- Deterministic backfill for pre-preset Clients. Do not rewrite their existing grants or auth.
UPDATE oauth_clients
SET application_type = CASE
    WHEN grant_types = ARRAY['client_credentials']::TEXT[] THEN 'machine_to_machine'
    WHEN client_type = 'public' AND grant_types @> ARRAY['authorization_code']::TEXT[] THEN 'single_page_web'
    WHEN client_type = 'confidential' AND grant_types @> ARRAY['authorization_code']::TEXT[] THEN 'regular_web'
    WHEN client_type = 'confidential' THEN 'machine_to_machine'
    ELSE 'single_page_web'
END;

-- JSONB is intentionally additive: older binaries ignore this key and serde defaults preserve
-- mixed-version reads if a Realm still has a document without it.
UPDATE realms
SET security_config = security_config || jsonb_build_object(
    'refresh_token_ttl_seconds',
    COALESCE((security_config->>'refresh_token_ttl_seconds')::INTEGER, 1209600)
)
WHERE NOT security_config ? 'refresh_token_ttl_seconds';

-- Machine-issued tokens have no human subject/session/family. A nullable principal column lets
-- existing human issuance rows remain unchanged while preserving revocation evidence.
ALTER TABLE issued_tokens
    ALTER COLUMN realm_user_id DROP NOT NULL,
    ADD COLUMN client_principal BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN token_id TEXT NULL,
    ADD COLUMN revoked_at TIMESTAMPTZ NULL;

CREATE UNIQUE INDEX issued_tokens_machine_token_id_key
    ON issued_tokens(realm_id, token_id)
    WHERE client_principal;

ALTER TABLE issued_tokens
    DROP CONSTRAINT issued_tokens_grant_type_check,
    ADD CONSTRAINT issued_tokens_grant_type_check
        CHECK (grant_type IN ('authorization_code', 'refresh_token', 'client_credentials'));
