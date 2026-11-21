ALTER TABLE platform_principals ADD COLUMN display_name TEXT NOT NULL DEFAULT 'Workspace member' CHECK(length(display_name) BETWEEN 1 AND 200);
CREATE TABLE platform_invitations (
 id UUID NOT NULL UNIQUE,
 workspace_id UUID NOT NULL REFERENCES platform_workspaces(id),
 recipient_email TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('owner','admin','developer','business_analyst','viewer')),
 created_by UUID NOT NULL REFERENCES platform_principals(id),
 token_verifier BYTEA NOT NULL CHECK(octet_length(token_verifier)=32),
 expires_at TIMESTAMPTZ NOT NULL DEFAULT now()+interval '7 days',
 consumed_by UUID REFERENCES platform_principals(id),
 revoked_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(workspace_id,id)
);
CREATE INDEX platform_invitations_workspace ON platform_invitations(workspace_id,created_at,id);
CREATE TABLE platform_notification_outbox (
 id UUID PRIMARY KEY,
 workspace_id UUID NOT NULL,
 invitation_id UUID NOT NULL,
 protected_payload BYTEA,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','leased','delivered','expired')),
 lease_id UUID,
 lease_until TIMESTAMPTZ,
 attempts INTEGER NOT NULL DEFAULT 0,
 available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 FOREIGN KEY(workspace_id,invitation_id) REFERENCES platform_invitations(workspace_id,id),
 CHECK((status IN ('pending','leased'))=(protected_payload IS NOT NULL))
);
CREATE INDEX platform_notification_due ON platform_notification_outbox(available_at,id) WHERE status IN ('pending','leased');
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version=4;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK(schema_version=4);
