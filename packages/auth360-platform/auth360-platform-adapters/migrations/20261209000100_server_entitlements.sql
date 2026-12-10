-- Nullable legacy sponsorship requires explicit reviewed attribution. No resource changes.
CREATE TABLE platform_entitlement_accounts (
 principal_id UUID PRIMARY KEY REFERENCES platform_principals(id),
 plan TEXT NOT NULL DEFAULT 'free' CHECK(plan IN ('free','paid')),
 revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0)
);
INSERT INTO platform_entitlement_accounts(principal_id) SELECT id FROM platform_principals;
ALTER TABLE platform_workspaces ADD COLUMN sponsor_id UUID REFERENCES platform_entitlement_accounts(principal_id);
CREATE FUNCTION platform_sponsor_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF OLD.sponsor_id IS NOT NULL AND NEW.sponsor_id IS DISTINCT FROM OLD.sponsor_id THEN
 RAISE EXCEPTION 'immutable workspace sponsorship'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER platform_sponsor_immutable BEFORE UPDATE ON platform_workspaces FOR EACH ROW EXECUTE FUNCTION platform_sponsor_immutable();
CREATE TABLE platform_entitlement_policy (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton),
 revision BIGINT NOT NULL CHECK(revision>0),
 enabled BOOLEAN NOT NULL,
 paid_limit INTEGER CHECK(paid_limit BETWEEN 2 AND 1000000),
 upgrade_url TEXT CHECK(length(upgrade_url)<=2048)
);
-- No default activated policy. An operator must review mappings and worker cutover.
ALTER TABLE platform_workspaces ADD UNIQUE(id,sponsor_id);
CREATE TABLE platform_server_reservations (
 workspace_id UUID NOT NULL,
 deployment_id UUID PRIMARY KEY,
 account_id UUID NOT NULL REFERENCES platform_entitlement_accounts(principal_id),
 admission_order BIGSERIAL UNIQUE,
 policy_revision BIGINT NOT NULL CHECK(policy_revision>0),
 effects_started BOOLEAN NOT NULL DEFAULT false,
 released_at TIMESTAMPTZ,
 FOREIGN KEY(workspace_id,deployment_id) REFERENCES platform_deployments(workspace_id,id),
 FOREIGN KEY(workspace_id,account_id) REFERENCES platform_workspaces(id,sponsor_id)
);
CREATE INDEX platform_account_usage ON platform_server_reservations(account_id,admission_order) WHERE released_at IS NULL;
CREATE FUNCTION platform_charge_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF (NEW.workspace_id,NEW.deployment_id,NEW.account_id,NEW.admission_order) IS DISTINCT FROM
 (OLD.workspace_id,OLD.deployment_id,OLD.account_id,OLD.admission_order)
 OR (OLD.effects_started AND NOT NEW.effects_started)
 OR (OLD.released_at IS NOT NULL AND NEW.released_at IS DISTINCT FROM OLD.released_at)
 THEN RAISE EXCEPTION 'immutable entitlement charge'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER platform_charge_immutable BEFORE UPDATE ON platform_server_reservations FOR EACH ROW EXECUTE FUNCTION platform_charge_immutable();
CREATE TABLE platform_entitlement_audit (
 id BIGSERIAL PRIMARY KEY,
 operator_reference TEXT NOT NULL CHECK(length(operator_reference) BETWEEN 1 AND 200),
 action TEXT NOT NULL,
 resource_id UUID,
 details JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE platform_installation DROP CONSTRAINT platform_installation_schema_version_check;
UPDATE platform_installation SET schema_version=8;
ALTER TABLE platform_installation ADD CONSTRAINT platform_installation_schema_version_check CHECK(schema_version=8);
-- Old running workers cannot cross the effect gate for an unreserved new intent.
-- Existing operations remain recoverable after reviewed legacy attribution.
CREATE FUNCTION platform_require_effect_reservation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF OLD.external_started_at IS NULL AND NEW.external_started_at IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM platform_server_reservations r WHERE r.deployment_id=NEW.deployment_id AND r.effects_started AND r.released_at IS NULL
 ) AND NOT EXISTS(SELECT 1 FROM platform_jobs j WHERE j.deployment_id=NEW.deployment_id AND j.external_started_at IS NOT NULL)
 THEN RAISE EXCEPTION 'policy-aware worker admission required'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER platform_effect_reservation BEFORE UPDATE ON platform_jobs FOR EACH ROW EXECUTE FUNCTION platform_require_effect_reservation();
