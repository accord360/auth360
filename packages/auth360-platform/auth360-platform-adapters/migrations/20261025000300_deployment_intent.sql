CREATE TABLE platform_deployments (
 workspace_id UUID NOT NULL REFERENCES platform_workspaces(id),
 id UUID NOT NULL UNIQUE,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
 product TEXT NOT NULL CHECK(product='customer_identity'),
 administrator_identifier TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('requested','provisioning','ready','stopping','stopped','starting','failed','retiring','retired')),
 desired_state TEXT NOT NULL CHECK(desired_state IN ('running','stopped','retired')),
 stage TEXT NOT NULL DEFAULT 'queued',
 safe_error TEXT,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 desired_version TEXT NOT NULL,
 installed_version TEXT,
 observed_at TIMESTAMPTZ,
 api_port INTEGER NOT NULL UNIQUE CHECK(api_port BETWEEN 32000 AND 32999),
 ui_port INTEGER NOT NULL UNIQUE CHECK(ui_port BETWEEN 33000 AND 33999),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(workspace_id,id)
);
CREATE INDEX platform_deployments_page ON platform_deployments(workspace_id,id);
CREATE TABLE platform_deployment_requests (
 workspace_id UUID NOT NULL REFERENCES platform_workspaces(id),
 actor_id UUID NOT NULL REFERENCES platform_principals(id),
 idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 8 AND 128),
 payload_hash BYTEA NOT NULL CHECK(octet_length(payload_hash)=32),
 deployment_id UUID NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(workspace_id,actor_id,idempotency_key),
 FOREIGN KEY(workspace_id,deployment_id) REFERENCES platform_deployments(workspace_id,id)
);
CREATE TABLE platform_jobs (
 id UUID PRIMARY KEY,
 workspace_id UUID NOT NULL,
 deployment_id UUID NOT NULL,
 actor_id UUID NOT NULL REFERENCES platform_principals(id),
 command TEXT NOT NULL CHECK(command IN ('create','start','stop','retry','retire')),
 status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','leased','succeeded','failed')),
 fence BIGINT NOT NULL DEFAULT 0,
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_owner UUID,
 lease_until TIMESTAMPTZ,
 available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 FOREIGN KEY(workspace_id,deployment_id) REFERENCES platform_deployments(workspace_id,id),
 CHECK((status='leased')=(lease_owner IS NOT NULL AND lease_until IS NOT NULL))
);
CREATE UNIQUE INDEX platform_one_active_job ON platform_jobs(deployment_id) WHERE status IN ('queued','leased');
CREATE INDEX platform_jobs_due ON platform_jobs(available_at,id) WHERE status IN ('queued','leased');
CREATE TABLE platform_deployment_secrets (
 workspace_id UUID NOT NULL,
 deployment_id UUID NOT NULL,
 protected_config BYTEA NOT NULL,
 protected_handoff BYTEA,
 handoff_expires_at TIMESTAMPTZ,
 handoff_consumed_by UUID REFERENCES platform_principals(id),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(workspace_id,deployment_id),
 FOREIGN KEY(workspace_id,deployment_id) REFERENCES platform_deployments(workspace_id,id)
);
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version=3;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK(schema_version=3);
