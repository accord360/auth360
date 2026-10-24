-- Additive upgrade from the foundation; preserve installation provenance.
ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check;
ALTER TABLE customer_installation ADD CONSTRAINT customer_installation_schema_version_check CHECK (schema_version IN (1, 2));

CREATE TABLE customer_deployment (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    public_origin TEXT NOT NULL UNIQUE,
    bootstrap_completed BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0)
);
CREATE TABLE identity_directories (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 200),
    issuer TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active','disabled','retired')),
    signup_policy TEXT NOT NULL CHECK (signup_policy IN ('open','invite_only','closed')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Immutable issuer and terminal retirement are protected even from a mistaken query.
CREATE FUNCTION protect_identity_directory() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.issuer IS DISTINCT FROM OLD.issuer THEN
        RAISE EXCEPTION 'immutable directory identity';
    END IF;
    IF OLD.status = 'retired' AND NEW.status <> 'retired' THEN
        RAISE EXCEPTION 'retirement is terminal';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER identity_directory_identity BEFORE UPDATE ON identity_directories
FOR EACH ROW EXECUTE FUNCTION protect_identity_directory();

CREATE TABLE customer_administrators (
    id UUID PRIMARY KEY,
    normalized_identifier TEXT NOT NULL UNIQUE CHECK (length(normalized_identifier) BETWEEN 1 AND 320),
    display_name TEXT NOT NULL CHECK (length(display_name) <= 200),
    status TEXT NOT NULL CHECK (status IN ('pending','active','suspended')),
    must_rotate_credential BOOLEAN NOT NULL DEFAULT TRUE,
    security_revision BIGINT NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE customer_administrator_grants (
    id UUID PRIMARY KEY,
    administrator_id UUID NOT NULL REFERENCES customer_administrators(id),
    identity_directory_id UUID REFERENCES identity_directories(id),
    deployment_owner BOOLEAN NOT NULL DEFAULT FALSE,
    permissions TEXT[] NOT NULL DEFAULT '{}',
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    CHECK ((deployment_owner AND identity_directory_id IS NULL AND cardinality(permissions) = 0)
        OR (NOT deployment_owner AND identity_directory_id IS NOT NULL AND cardinality(permissions) > 0)),
    UNIQUE NULLS NOT DISTINCT (administrator_id, identity_directory_id)
);
-- Audit principals use separate columns; later customer principals get a composite FK.
CREATE TABLE customer_administration_audit (
    id UUID PRIMARY KEY,
    identity_directory_id UUID REFERENCES identity_directories(id),
    administrator_id UUID REFERENCES customer_administrators(id),
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('administrator','operator','bootstrap')),
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    target_id UUID NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((actor_kind = 'administrator') = (administrator_id IS NOT NULL))
);
CREATE INDEX customer_administration_audit_directory_page
    ON customer_administration_audit(identity_directory_id, occurred_at, id);
CREATE FUNCTION reject_customer_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit is append only';
END;
$$;
CREATE TRIGGER customer_administration_audit_append_only
BEFORE UPDATE OR DELETE ON customer_administration_audit
FOR EACH ROW EXECUTE FUNCTION reject_customer_audit_mutation();
UPDATE customer_installation SET schema_version = 2;
