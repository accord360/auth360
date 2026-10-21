CREATE INDEX tenant_members_directory_idx ON tenant_user_mappings (tenant_id, display_name, user_id) WHERE status = 'active';
CREATE INDEX management_groups_directory_idx ON groups (tenant_id, name, id);
