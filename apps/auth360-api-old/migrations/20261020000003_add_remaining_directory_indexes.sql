CREATE INDEX realm_users_directory_idx ON realm_users (realm_id, display_name, id);
CREATE INDEX realm_groups_directory_idx ON realm_groups (realm_id, name, id);
CREATE INDEX realm_roles_directory_idx ON realm_roles (realm_id, name, id);
CREATE INDEX resource_sets_directory_idx ON resource_sets (tenant_id, name, id);
CREATE INDEX custom_roles_directory_idx ON roles (tenant_id, name, id);
