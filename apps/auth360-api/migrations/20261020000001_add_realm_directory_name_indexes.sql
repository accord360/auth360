-- Keyset directory queries constrain realm_id and order by (name,id).
CREATE INDEX oauth_clients_realm_name_id_idx ON oauth_clients (realm_id, name, id);
CREATE INDEX resource_servers_realm_name_id_idx ON resource_servers (realm_id, name, id);
