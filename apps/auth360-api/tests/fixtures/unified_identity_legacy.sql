-- Deterministic pre-unification fixture. Load only into an isolated SQLx test
-- database after all legacy migrations and before the unified migration under
-- test. Values are deliberately synthetic and contain no usable credentials.
BEGIN;

INSERT INTO customer_workspaces (id, name) VALUES
    ('wsp_fixture_alpha', 'Fixture Alpha'),
    ('wsp_fixture_beta', 'Fixture Beta');

INSERT INTO operator_principals
    (id, login_name, display_name, status, revision)
VALUES
    ('opr_fixture_owner', 'fixture.owner', 'Fixture Owner', 'active', 3),
    ('opr_fixture_disabled', 'fixture.disabled', 'Fixture Disabled', 'disabled', 2);

INSERT INTO operator_email_identifiers
    (id, operator_id, normalized_email, verified_at)
VALUES
    ('oei_fixture_owner', 'opr_fixture_owner', 'shared@example.test', NOW() - INTERVAL '30 days'),
    ('oei_fixture_disabled', 'opr_fixture_disabled', 'disabled@example.test', NOW() - INTERVAL '30 days');

INSERT INTO operator_credentials
    (id, operator_id, password_hash, status, last_used_at)
VALUES
    ('ocd_fixture_owner', 'opr_fixture_owner', '$argon2id$fixture-owner', 'active', NOW() - INTERVAL '1 day'),
    ('ocd_fixture_disabled', 'opr_fixture_disabled', '$argon2id$fixture-disabled', 'disabled', NULL);

INSERT INTO customer_workspace_memberships
    (id, workspace_id, operator_id, role)
VALUES
    ('wmb_fixture_owner_alpha', 'wsp_fixture_alpha', 'opr_fixture_owner', 'owner'),
    ('wmb_fixture_owner_beta', 'wsp_fixture_beta', 'opr_fixture_owner', 'owner'),
    ('wmb_fixture_disabled_alpha', 'wsp_fixture_alpha', 'opr_fixture_disabled', 'member');

INSERT INTO realms
    (id, slug, name, issuer, status, security_config, workspace_id, created_by_operator_id)
VALUES
    ('rlm_fixture_alpha_a', 'fixture-alpha-a', 'Fixture Alpha A', 'https://fixture.example/alpha/a', 'active', '{}'::JSONB, 'wsp_fixture_alpha', 'opr_fixture_owner'),
    ('rlm_fixture_alpha_b', 'fixture-alpha-b', 'Fixture Alpha B', 'https://fixture.example/alpha/b', 'active', '{}'::JSONB, 'wsp_fixture_alpha', 'opr_fixture_owner'),
    ('rlm_fixture_beta_a', 'fixture-beta-a', 'Fixture Beta A', 'https://fixture.example/beta/a', 'active', '{}'::JSONB, 'wsp_fixture_beta', 'opr_fixture_owner');

INSERT INTO oauth_clients
    (id, realm_id, name, client_type, token_endpoint_auth_method, grant_types,
     workspace_id, created_by_operator_id)
VALUES
    ('cli_fixture_console', 'rlm_fixture_alpha_a', 'Fixture Console', 'confidential', 'client_secret_basic', ARRAY['authorization_code'], 'wsp_fixture_alpha', 'opr_fixture_owner'),
    ('cli_fixture_app', 'rlm_fixture_alpha_b', 'Fixture App', 'public', 'none', ARRAY['authorization_code'], 'wsp_fixture_alpha', 'opr_fixture_owner');

INSERT INTO operator_role_assignments
    (id, operator_id, role_id, realm_id)
VALUES
    ('ora_fixture_owner_platform', 'opr_fixture_owner', 'rol_platform_administrator', NULL),
    ('ora_fixture_disabled_realm', 'opr_fixture_disabled', 'rol_auditor', 'rlm_fixture_alpha_a');

INSERT INTO management_access_grants
    (id, workspace_id, operator_id, target_type, realm_id, client_id, created_by_operator_id)
VALUES
    ('mag_fixture_client', 'wsp_fixture_alpha', 'opr_fixture_disabled', 'client', 'rlm_fixture_alpha_b', 'cli_fixture_app', 'opr_fixture_owner');
INSERT INTO management_access_grant_permissions (grant_id, permission_code) VALUES
    ('mag_fixture_client', 'client_read');

INSERT INTO principals
    (id, realm_id, kind, status, revision, disabled_at)
VALUES
    ('usr_fixture_alpha_a', 'rlm_fixture_alpha_a', 'user', 'active', 4, NULL),
    ('usr_fixture_alpha_b', 'rlm_fixture_alpha_b', 'user', 'active', 2, NULL),
    ('usr_fixture_beta_disabled', 'rlm_fixture_beta_a', 'user', 'disabled', 5, NOW() - INTERVAL '2 days');

INSERT INTO users (principal_id, realm_id, display_name) VALUES
    ('usr_fixture_alpha_a', 'rlm_fixture_alpha_a', 'Shared Email Alpha A'),
    ('usr_fixture_alpha_b', 'rlm_fixture_alpha_b', 'Shared Email Alpha B'),
    ('usr_fixture_beta_disabled', 'rlm_fixture_beta_a', 'Disabled Realm User');

INSERT INTO user_identifiers
    (id, realm_id, principal_id, kind, value, normalized_value, is_primary, verified_at)
VALUES
    ('uid_fixture_alpha_a', 'rlm_fixture_alpha_a', 'usr_fixture_alpha_a', 'email', 'shared@example.test', 'shared@example.test', TRUE, NOW() - INTERVAL '20 days'),
    ('uid_fixture_alpha_b', 'rlm_fixture_alpha_b', 'usr_fixture_alpha_b', 'email', 'shared@example.test', 'shared@example.test', TRUE, NOW() - INTERVAL '10 days'),
    ('uid_fixture_beta_disabled', 'rlm_fixture_beta_a', 'usr_fixture_beta_disabled', 'email', 'disabled.realm@example.test', 'disabled.realm@example.test', TRUE, NOW() - INTERVAL '5 days');

INSERT INTO user_password_credentials
    (id, realm_id, principal_id, password_hash, status, last_used_at)
VALUES
    ('upc_fixture_alpha_a', 'rlm_fixture_alpha_a', 'usr_fixture_alpha_a', '$argon2id$fixture-user-a', 'active', NOW() - INTERVAL '1 day'),
    ('upc_fixture_alpha_b', 'rlm_fixture_alpha_b', 'usr_fixture_alpha_b', '$argon2id$fixture-user-b', 'active', NULL),
    ('upc_fixture_beta_disabled', 'rlm_fixture_beta_a', 'usr_fixture_beta_disabled', '$argon2id$fixture-user-disabled', 'active', NULL);

INSERT INTO operator_sessions
    (id, operator_id, client_id, realm_id, session_verifier, authorization_revision, expires_at)
VALUES
    ('ses_fixture_owner', 'opr_fixture_owner', 'cli_fixture_console', 'rlm_fixture_alpha_a', decode(repeat('11', 32), 'hex'), 1, NOW() + INTERVAL '1 hour');

INSERT INTO console_bff_sessions
    (id, handle_verifier, csrf_verifier, operator_session_id, operator_id,
     realm_id, client_id, authorization_revision, session_revision, expires_at)
VALUES
    ('cbs_fixture_owner', decode(repeat('22', 32), 'hex'), decode(repeat('33', 32), 'hex'),
     'ses_fixture_owner', 'opr_fixture_owner', 'rlm_fixture_alpha_a',
     'cli_fixture_console', 1, 1, NOW() + INTERVAL '1 hour');

INSERT INTO user_sessions
    (id, handle_verifier, realm_id, principal_id, credential_id,
     authentication_method, security_revision, idle_expires_at, absolute_expires_at)
VALUES
    ('uss_fixture_alpha_a', decode(repeat('44', 32), 'hex'), 'rlm_fixture_alpha_a',
     'usr_fixture_alpha_a', 'upc_fixture_alpha_a', 'password', 1,
     NOW() + INTERVAL '30 minutes', NOW() + INTERVAL '8 hours');

INSERT INTO pending_operator_signups
    (id, normalized_email, display_name, workspace_name, password_hash,
     verification_verifier, expires_at)
VALUES
    ('psg_fixture_pending', 'pending@example.test', 'Pending Fixture', 'Pending Workspace',
     '$argon2id$fixture-pending', decode(repeat('55', 32), 'hex'), NOW() + INTERVAL '30 minutes');

INSERT INTO pending_management_invitations
    (id, normalized_email, workspace_id, target_type, realm_id, client_id,
     created_by_operator_id, expires_at)
VALUES
    ('pmi_fixture_unknown', 'unknown@example.test', 'wsp_fixture_alpha', 'client',
     'rlm_fixture_alpha_b', 'cli_fixture_app', 'opr_fixture_owner', NOW() + INTERVAL '7 days');
INSERT INTO pending_management_invitation_permissions (invitation_id, permission_code) VALUES
    ('pmi_fixture_unknown', 'client_read');

INSERT INTO audit_events
    (id, realm_id, event_type, object_type, object_id, outcome,
     actor_operator_id, actor_session_id, actor_client_id, correlation_id, metadata)
VALUES
    ('aev_fixture_operator', 'rlm_fixture_alpha_a', 'fixture.operator.action',
     'operator', 'opr_fixture_owner', 'success', 'opr_fixture_owner',
     'ses_fixture_owner', 'cli_fixture_console', 'fixture-correlation',
     '{"fixture":true}'::JSONB),
    ('aev_fixture_user', 'rlm_fixture_alpha_a', 'fixture.user.login',
     'user_session', 'uss_fixture_alpha_a', 'success', NULL, NULL,
     'cli_fixture_console', 'fixture-user-correlation', '{"fixture":true}'::JSONB);

COMMIT;
