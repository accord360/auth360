CREATE TABLE platform_installation (
 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
 product TEXT NOT NULL CHECK (product = 'auth360-platform'),
 installation_id UUID NOT NULL UNIQUE,
 schema_version INTEGER NOT NULL CHECK (schema_version = 1),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE platform_principals (
 id UUID PRIMARY KEY,
 issuer TEXT NOT NULL,
 subject TEXT NOT NULL,
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE (issuer, subject)
);
CREATE TABLE platform_login_transactions (
 id UUID PRIMARY KEY,
 state_verifier BYTEA NOT NULL UNIQUE,
 binding_verifier BYTEA NOT NULL,
 protected_payload BYTEA NOT NULL,
 return_path TEXT NOT NULL CHECK (return_path IN ('/', '/workspaces')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 expires_at TIMESTAMPTZ NOT NULL,
 consumed_at TIMESTAMPTZ,
 CHECK (expires_at > created_at AND expires_at <= created_at + interval '10 minutes')
);
CREATE TABLE platform_sessions (
 id UUID PRIMARY KEY,
 principal_id UUID NOT NULL REFERENCES platform_principals(id),
 verifier BYTEA NOT NULL UNIQUE,
 protected_tokens BYTEA NOT NULL,
 refresh_state TEXT NOT NULL DEFAULT 'idle' CHECK (refresh_state IN ('idle', 'refreshing', 'reauthenticate')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 absolute_expires_at TIMESTAMPTZ NOT NULL,
 revoked_at TIMESTAMPTZ,
 CHECK (absolute_expires_at > created_at AND absolute_expires_at <= created_at + interval '8 hours')
);
CREATE INDEX platform_sessions_principal ON platform_sessions(principal_id);
CREATE TABLE platform_workspaces (
 id UUID PRIMARY KEY,
 kind TEXT NOT NULL CHECK (kind IN ('personal', 'team')),
 personal_principal_id UUID UNIQUE REFERENCES platform_principals(id),
 name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
 revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 CHECK ((kind = 'personal') = (personal_principal_id IS NOT NULL))
);
CREATE TABLE platform_memberships (
 workspace_id UUID NOT NULL REFERENCES platform_workspaces(id),
 principal_id UUID NOT NULL REFERENCES platform_principals(id),
 role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'business_analyst', 'viewer')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY (workspace_id, principal_id)
);
CREATE INDEX platform_memberships_principal ON platform_memberships(principal_id);
CREATE TABLE platform_audit (
 id UUID PRIMARY KEY,
 workspace_id UUID NOT NULL REFERENCES platform_workspaces(id),
 actor_id UUID NOT NULL REFERENCES platform_principals(id),
 action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 80),
 resource_id UUID NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX platform_audit_workspace ON platform_audit(workspace_id, created_at, id);
