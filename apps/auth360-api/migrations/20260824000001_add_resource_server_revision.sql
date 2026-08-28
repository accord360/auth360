-- Additive optimistic-concurrency column, mirroring `oauth_clients.config_revision`, so the new
-- Resource Server detail page can safely update name/audience/require_dpop/status.
ALTER TABLE resource_servers
    ADD COLUMN config_revision BIGINT NOT NULL DEFAULT 1 CHECK (config_revision > 0);
