-- The post-cutover Realm configuration API attributes management actions through
-- `plane_audit_events` and Tenant ownership through `tenant_realm_mappings`.
-- These legacy Workspace foreign keys must therefore be nullable before a
-- Tenant-owned Realm can create OAuth configuration without manufacturing a
-- retired Workspace identity.
--
-- Keep the columns until the cleanup migration: older historical rows and the
-- test-only compatibility router still read them during the supported upgrade
-- window. New-model writers leave them NULL.

ALTER TABLE realms ALTER COLUMN workspace_id DROP NOT NULL;
ALTER TABLE oauth_clients ALTER COLUMN workspace_id DROP NOT NULL;
ALTER TABLE resource_servers ALTER COLUMN workspace_id DROP NOT NULL;
ALTER TABLE scopes ALTER COLUMN workspace_id DROP NOT NULL;
