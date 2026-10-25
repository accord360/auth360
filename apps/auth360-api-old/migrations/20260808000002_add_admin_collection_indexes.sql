CREATE INDEX realms_created_id_idx ON realms (created_at, id);
CREATE INDEX oauth_clients_realm_created_id_idx
    ON oauth_clients (realm_id, created_at, id);
CREATE INDEX resource_servers_realm_created_id_idx
    ON resource_servers (realm_id, created_at, id);
CREATE INDEX client_allowed_scopes_realm_client_created_scope_idx
    ON client_allowed_scopes (realm_id, client_id, created_at, scope_id);
CREATE INDEX signing_keys_realm_created_id_idx
    ON signing_keys (realm_id, created_at, id);
CREATE INDEX audit_events_realm_occurred_id_idx
    ON audit_events (realm_id, occurred_at DESC, id DESC);
