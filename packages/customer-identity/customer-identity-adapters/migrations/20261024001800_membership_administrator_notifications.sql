ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK(schema_version BETWEEN 1 AND 19);
CREATE TABLE customer_organization_invitations (
 identity_directory_id UUID NOT NULL,
 id UUID NOT NULL,
 organization_id UUID NOT NULL,
 recipient TEXT NOT NULL CHECK(length(recipient) BETWEEN 1 AND 320),
 role TEXT NOT NULL CHECK(role IN ('admin','member')),
 token_verifier BYTEA NOT NULL CHECK(octet_length(token_verifier)=32),
 inviter_administrator_id UUID REFERENCES customer_administrators(id),
 inviter_user_id UUID,
 expires_at_seconds BIGINT NOT NULL,
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,organization_id) REFERENCES customer_organizations(identity_directory_id,id),
 FOREIGN KEY(identity_directory_id,inviter_user_id) REFERENCES customer_users(identity_directory_id,id),
 CHECK((inviter_administrator_id IS NULL)<>(inviter_user_id IS NULL))
);
CREATE UNIQUE INDEX customer_pending_organization_invitation ON customer_organization_invitations(identity_directory_id,organization_id,recipient) WHERE NOT consumed;
CREATE TABLE customer_administrator_challenges (
 id UUID PRIMARY KEY,
 administrator_id UUID NOT NULL REFERENCES customer_administrators(id),
 purpose TEXT NOT NULL CHECK(purpose IN ('administrator_invitation','administrator_recovery')),
 token_verifier BYTEA NOT NULL CHECK(octet_length(token_verifier)=32),
 security_revision BIGINT NOT NULL CHECK(security_revision>0),
 expires_at_seconds BIGINT NOT NULL,
 consumed BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE(id,administrator_id)
);
CREATE UNIQUE INDEX customer_pending_administrator_challenge ON customer_administrator_challenges(administrator_id,purpose) WHERE NOT consumed;
CREATE TABLE customer_notification_outbox (
 id UUID PRIMARY KEY,
 identity_directory_id UUID REFERENCES identity_directories(id),
 organization_invitation_id UUID,
 administrator_challenge_id UUID,
 administrator_id UUID,
 purpose TEXT NOT NULL CHECK(purpose IN ('organization_invitation','administrator_invitation','administrator_recovery')),
 encrypted_payload BYTEA,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','leased','delivered','expired')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
 available_at_seconds BIGINT NOT NULL,
 expires_at_seconds BIGINT NOT NULL,
 lease_id UUID,
 lease_expires_at_seconds BIGINT,
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 FOREIGN KEY(identity_directory_id,organization_invitation_id) REFERENCES customer_organization_invitations(identity_directory_id,id),
 FOREIGN KEY(administrator_challenge_id,administrator_id) REFERENCES customer_administrator_challenges(id,administrator_id),
 CHECK((purpose='organization_invitation' AND identity_directory_id IS NOT NULL AND organization_invitation_id=id AND administrator_challenge_id IS NULL AND administrator_id IS NULL) OR (purpose<>'organization_invitation' AND identity_directory_id IS NULL AND organization_invitation_id IS NULL AND administrator_challenge_id=id AND administrator_id IS NOT NULL)),
 CHECK((status IN ('pending','leased') AND encrypted_payload IS NOT NULL AND octet_length(encrypted_payload) BETWEEN 29 AND 16413) OR (status IN ('delivered','expired') AND encrypted_payload IS NULL)),
 CHECK((status='leased' AND lease_id IS NOT NULL AND lease_expires_at_seconds IS NOT NULL) OR (status<>'leased' AND lease_id IS NULL AND lease_expires_at_seconds IS NULL))
);
CREATE INDEX customer_notification_due ON customer_notification_outbox(available_at_seconds,id) WHERE status IN ('pending','leased');
DO $$ DECLARE tab TEXT; BEGIN FOREACH tab IN ARRAY ARRAY['customer_organization_invitations','customer_administrator_challenges','customer_notification_outbox'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION customer_touch_updated_at()',tab || '_timestamps',tab);
END LOOP; END $$;
CREATE VIEW customer_notification_delivery AS
SELECT o.*,CASE WHEN o.purpose='organization_invitation' THEN o.id ELSE o.administrator_id END AS subject_id,
CASE WHEN o.purpose='organization_invitation' THEN NOT i.consumed AND org.enabled AND d.status='active' AND i.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint
ELSE NOT c.consumed AND c.security_revision=a.security_revision AND c.purpose=o.purpose AND c.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint AND ((o.purpose='administrator_invitation' AND a.status='pending') OR (o.purpose='administrator_recovery' AND a.status='active')) END AS eligible
FROM customer_notification_outbox o
LEFT JOIN customer_organization_invitations i ON (i.identity_directory_id,i.id)=(o.identity_directory_id,o.organization_invitation_id)
LEFT JOIN customer_organizations org ON (org.identity_directory_id,org.id)=(i.identity_directory_id,i.organization_id)
LEFT JOIN identity_directories d ON d.id=o.identity_directory_id
LEFT JOIN customer_administrator_challenges c ON (c.id,c.administrator_id)=(o.administrator_challenge_id,o.administrator_id)
LEFT JOIN customer_administrators a ON a.id=o.administrator_id;
UPDATE customer_installation SET schema_version=19;
