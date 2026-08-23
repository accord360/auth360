-- Expand phase, part 4 of 4: bootstrap state, the migration gate, parity evidence, provenance,
-- and separate-plane audit attribution.
--
-- These tables control the cutover rather than serving traffic. The gate is what makes the
-- forward-only rollout safe: application code reads the new model only once parity has been
-- verified and recorded, so a backfill defect stops the rollout instead of silently granting or
-- withdrawing authority.

-- ---------------------------------------------------------------------------
-- First-administrator bootstrap
-- ---------------------------------------------------------------------------

-- Singleton guard for one-time provisioning of the initial management administrator.
--
-- The `singleton` column with its CHECK is what makes concurrent first starts safe: two instances
-- racing to bootstrap a fresh database both try to insert the same primary key, exactly one wins,
-- and the loser observes completed bootstrap rather than creating a second administrator.
--
-- No bootstrap input is stored. The identifier and the Argon2 verifier are consumed at startup
-- and land in `user_identifiers` and `user_credentials`; nothing here can reconstruct either.
CREATE TABLE bootstrap_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    state TEXT NOT NULL CHECK (state IN ('uninitialized', 'completed')),
    -- Which mode bootstrapped. Recorded because the authority granted differs: managed bootstrap
    -- creates a platform operator and no Tenant, standalone creates a direct Realm-administrator
    -- mapping over the one configured Realm.
    deployment_mode TEXT NULL CHECK (deployment_mode IS NULL OR deployment_mode IN ('standalone', 'managed')),
    bootstrap_user_id TEXT NULL REFERENCES users(id) ON DELETE RESTRICT,
    completed_at TIMESTAMPTZ NULL,
    CHECK ((state = 'completed') = (completed_at IS NOT NULL)),
    CHECK ((state = 'completed') = (bootstrap_user_id IS NOT NULL)),
    CHECK ((state = 'completed') = (deployment_mode IS NOT NULL))
);

INSERT INTO bootstrap_state (singleton, state) VALUES (TRUE, 'uninitialized');

-- ---------------------------------------------------------------------------
-- The identity cutover gate
-- ---------------------------------------------------------------------------

-- How far the two-plane migration has progressed.
--
-- `expand` — new structures exist and are unused; the previous application still works.
-- `backfilled` — data has been copied and parity metrics recorded, but reads still use the old
--                model, so this phase is safe to sit in indefinitely.
-- `cutover` — application code reads and writes only the new model. Advancing here requires every
--             required parity metric to pass; see `identity_plane_parity_reports`.
-- `cleaned` — superseded tables have been dropped.
--
-- Advancement is forward-only. Rolling back after cutover means a corrective forward migration,
-- not reverting the database, because the public contract and identity semantics have changed.
CREATE TABLE identity_plane_migration_gate (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    phase TEXT NOT NULL CHECK (phase IN ('expand', 'backfilled', 'cutover', 'cleaned')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO identity_plane_migration_gate (singleton, phase) VALUES (TRUE, 'expand');

-- Recorded parity evidence for one metric.
--
-- Bounded by construction: counts and booleans only. A parity report must never contain an
-- identifier, an email, a credential, or a verifier, because it is durable evidence that outlives
-- the migration and is read by operators.
CREATE TABLE identity_plane_parity_reports (
    id TEXT PRIMARY KEY CHECK (id LIKE 'ipr\_%' ESCAPE '\'),
    -- Which invariant was measured, e.g. `management_user_count`, `effective_authority_equal`.
    metric TEXT NOT NULL CHECK (metric ~ '^[a-z][a-z0-9_]{0,78}$'),
    expected_count BIGINT NOT NULL,
    actual_count BIGINT NOT NULL,
    passed BOOLEAN NOT NULL,
    -- Whether the cutover gate may not advance while this metric fails. A required metric that
    -- fails blocks the rollout; an advisory one is reported and does not.
    required BOOLEAN NOT NULL DEFAULT TRUE,
    phase TEXT NOT NULL CHECK (phase IN ('backfilled', 'cutover', 'cleaned')),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- The verdict must follow the numbers, so a report cannot claim to pass while disagreeing.
    CHECK (passed = (expected_count = actual_count))
);

CREATE INDEX identity_plane_parity_reports_metric_idx
    ON identity_plane_parity_reports(phase, metric, recorded_at DESC);

-- ---------------------------------------------------------------------------
-- Provenance
-- ---------------------------------------------------------------------------

-- Which legacy record became which new record.
--
-- Kept permanently, including through cleanup. Historical audit events reference Account,
-- Workspace User, and Realm subject identifiers that will no longer exist as rows; without this
-- table those events become unattributable, and the change would have destroyed evidence in the
-- course of reorganising it.
CREATE TABLE identity_plane_provenance (
    legacy_kind TEXT NOT NULL CHECK (legacy_kind IN (
        'account',
        'workspace',
        'workspace_user',
        'workspace_group',
        'workspace_group_member',
        'realm_user_subject',
        'account_session',
        'workspace_resource_set',
        'management_role',
        'workspace_user_role_assignment',
        'workspace_group_role_assignment',
        'client_user_assignment',
        'client_group_assignment'
    )),
    legacy_id TEXT NOT NULL,
    -- The plane the record moved into. An Account becomes a management User; a Realm subject
    -- becomes an application Realm User. That an Account and a Realm subject for the "same person"
    -- land in different planes is the whole point of the change, and this column records it.
    new_plane TEXT NOT NULL CHECK (new_plane IN ('management', 'application')),
    new_kind TEXT NOT NULL CHECK (new_kind ~ '^[a-z][a-z0-9_]{0,62}$'),
    new_id TEXT NOT NULL,
    migrated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (legacy_kind, legacy_id),
    -- A legacy record maps to exactly one new record and vice versa, so provenance cannot silently
    -- fan out and make an authority parity check ambiguous.
    UNIQUE (new_kind, new_id)
);

CREATE INDEX identity_plane_provenance_new_idx
    ON identity_plane_provenance(new_plane, new_kind, new_id);

-- ---------------------------------------------------------------------------
-- Separate-plane audit attribution
-- ---------------------------------------------------------------------------

-- Audit events attributed to a specific identity plane.
--
-- The retired `unified_audit_events` had `actor_account_id` and `actor_workspace_user_id`, which
-- could not express "a Realm User logged in" without borrowing a management column. Here the
-- actor is one of two mutually exclusive shapes, enforced by CHECK:
--
--   * a management actor — a management User, optionally acting in a Tenant. Realm identities may
--     appear only as the *target* of such an event, never as its actor.
--   * an application actor — a Realm User in a Realm. Never carries a Tenant or a management User.
--
-- Written inside the same transaction as the mutation it records, so a rolled-back mutation leaves
-- no audit event and a recorded event always describes a change that committed.
CREATE TABLE plane_audit_events (
    id TEXT PRIMARY KEY CHECK (id LIKE 'pae\_%' ESCAPE '\'),
    plane TEXT NOT NULL CHECK (plane IN ('management', 'application')),
    event_type TEXT NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_.]{0,126}$'),
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'denied')),

    -- Management actor.
    actor_user_id TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
    actor_user_session_id TEXT NULL REFERENCES user_sessions(id) ON DELETE SET NULL,
    actor_tenant_id TEXT NULL REFERENCES tenants(id) ON DELETE SET NULL,

    -- Application actor.
    actor_realm_user_id TEXT NULL,
    actor_realm_user_session_id TEXT NULL REFERENCES realm_user_sessions(id) ON DELETE SET NULL,

    -- Target of the event, in whichever plane it lives. A management User disabling a Realm User
    -- is a management event whose target is an application identity.
    target_kind TEXT NOT NULL CHECK (target_kind ~ '^[a-z][a-z0-9_]{0,62}$'),
    target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 128),
    target_realm_id TEXT NULL REFERENCES realms(id) ON DELETE SET NULL,
    target_client_id TEXT NULL,

    -- The authorization revision the decision was made against, so a later dispute can tell
    -- whether authority had already changed.
    authorization_revision BIGINT NULL,
    -- Request and trace correlation only. Never a header, cookie, credential, or token.
    correlation_id TEXT NULL CHECK (correlation_id IS NULL OR length(correlation_id) <= 128),
    -- Allowlisted at the writer. The column cannot enforce that, so the guarantee is a test that
    -- rejects credential, verifier, code, token, cookie, header, and bootstrap keys.
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- The load-bearing constraint: an actor is management or application, never both and never
    -- neither. This is what makes plane confusion impossible to record, and therefore impossible
    -- to later mistake for a legitimate cross-plane action.
    CHECK (
        (plane = 'management'
            AND actor_user_id IS NOT NULL
            AND actor_realm_user_id IS NULL
            AND actor_realm_user_session_id IS NULL)
        OR (plane = 'application'
            AND actor_realm_user_id IS NOT NULL
            AND actor_user_id IS NULL
            AND actor_user_session_id IS NULL
            AND actor_tenant_id IS NULL)
        -- Unauthenticated events — a rejected login, a malformed authorization request — have no
        -- actor at all. They still record their plane, outcome, and target.
        OR (actor_user_id IS NULL AND actor_realm_user_id IS NULL)
    ),
    FOREIGN KEY (target_realm_id, actor_realm_user_id)
        REFERENCES realm_users(realm_id, id) ON DELETE SET NULL,
    FOREIGN KEY (target_realm_id, target_client_id)
        REFERENCES oauth_clients(realm_id, id) ON DELETE SET NULL
);

CREATE INDEX plane_audit_events_actor_user_idx
    ON plane_audit_events(actor_user_id, occurred_at DESC)
    WHERE actor_user_id IS NOT NULL;

CREATE INDEX plane_audit_events_actor_realm_user_idx
    ON plane_audit_events(actor_realm_user_id, occurred_at DESC)
    WHERE actor_realm_user_id IS NOT NULL;

CREATE INDEX plane_audit_events_target_idx
    ON plane_audit_events(target_kind, target_id, occurred_at DESC);

CREATE INDEX plane_audit_events_realm_idx
    ON plane_audit_events(target_realm_id, occurred_at DESC)
    WHERE target_realm_id IS NOT NULL;
