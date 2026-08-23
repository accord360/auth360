//! Populated fixtures for the two-plane backfill.

use sqlx::PgPool;

async fn apply_through_expand(pool: &PgPool) {
    for (position, migration) in [
        include_str!("../migrations/20260807000001_create_todos.sql"),
        include_str!("../migrations/20260808000001_create_auth_kernel.sql"),
        include_str!("../migrations/20260808000002_add_admin_collection_indexes.sql"),
        include_str!("../migrations/20260809000001_establish_operator_access.sql"),
        include_str!("../migrations/20260809000002_add_console_session_vault.sql"),
        include_str!("../migrations/20260809000003_establish_principal_identity.sql"),
        include_str!("../migrations/20260811000001_establish_user_authentication.sql"),
        include_str!("../migrations/20260815000001_add_customer_onboarding_and_sharing.sql"),
        include_str!("../migrations/20260815000002_add_unified_workspace_identity.sql"),
        include_str!("../migrations/20260815000003_finalize_unified_identity_cutover.sql"),
        include_str!("../migrations/20260815000004_drop_realm_owned_human_identity.sql"),
        include_str!("../migrations/20260816000001_add_workspace_groups.sql"),
        include_str!("../migrations/20260816000002_drop_todo_scaffolding.sql"),
        include_str!("../migrations/20260816000003_add_resource_sets.sql"),
        include_str!("../migrations/20260816000004_backfill_resource_sets.sql"),
        include_str!("../migrations/20260816000005_drop_single_target_columns.sql"),
        include_str!("../migrations/20260817000001_expand_management_identity.sql"),
        include_str!("../migrations/20260817000002_expand_realm_identity.sql"),
        include_str!("../migrations/20260817000003_expand_oauth_protocol.sql"),
        include_str!("../migrations/20260817000004_expand_migration_control.sql"),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::raw_sql(migration)
            .execute(pool)
            .await
            .unwrap_or_else(|error| panic!("pre-backfill migration {position} failed: {error}"));
    }
}

async fn seed_management_identity(pool: &PgPool) {
    sqlx::raw_sql(
        r#"
        INSERT INTO customer_workspaces(id, name) VALUES
            ('wsp_backfill', 'Backfill Tenant'),
            ('wsp_second', 'Second Tenant');

        INSERT INTO accounts(
            id, display_name, status, revision, security_revision, created_at, updated_at
        ) VALUES (
            'acc_backfill', 'Backfill Admin', 'active', 3, 4,
            '2026-08-01 10:00:00+00', '2026-08-02 10:00:00+00'
        );
        INSERT INTO account_identifiers(
            id, account_id, kind, value, normalized_value, is_primary, verified_at,
            created_at, updated_at
        ) VALUES (
            'aei_backfill', 'acc_backfill', 'email', 'Admin@example.test',
            'admin@example.test', TRUE, '2026-08-01 11:00:00+00',
            '2026-08-01 10:00:00+00', '2026-08-01 11:00:00+00'
        );
        INSERT INTO account_password_credentials(
            id, account_id, password_hash, status, revision, created_at, updated_at, last_used_at
        ) VALUES (
            'acd_backfill', 'acc_backfill',
            '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            'active', 2, '2026-08-01 10:00:00+00', '2026-08-02 10:00:00+00',
            '2026-08-02 09:00:00+00'
        );
        INSERT INTO workspace_users(
            id, workspace_id, account_id, display_name, membership_role, status,
            revision, authorization_revision
        ) VALUES
            (
                'wusr_backfill', 'wsp_backfill', 'acc_backfill', 'Backfill Admin',
                'owner', 'active', 2, 7
            ),
            (
                'wusr_second', 'wsp_second', 'acc_backfill', 'Second Membership',
                'member', 'active', 5, 9
            );

        INSERT INTO account_sessions(
            id, account_id, handle_verifier, authentication_method, revision,
            security_revision, authorization_revision,
            selected_workspace_id, selected_workspace_user_id,
            authenticated_at, last_activity_at, expires_at
        ) VALUES (
            'ase_active', 'acc_backfill', decode(repeat('11', 32), 'hex'), 'password', 2,
            4, 7, 'wsp_backfill', 'wusr_backfill',
            '2026-08-02 08:00:00+00', '2026-08-02 09:00:00+00', '2027-08-02 08:00:00+00'
        );
        INSERT INTO account_sessions(
            id, account_id, handle_verifier, authentication_method, revision,
            security_revision, authorization_revision,
            authenticated_at, last_activity_at, expires_at, revoked_at, revocation_reason
        ) VALUES (
            'ase_revoked', 'acc_backfill', decode(repeat('22', 32), 'hex'), 'legacy_exchange', 1,
            4, 7, '2026-08-01 08:00:00+00', '2026-08-01 09:00:00+00',
            '2027-08-01 08:00:00+00', '2026-08-01 10:00:00+00', 'logout'
        );

        INSERT INTO account_auth_attempts(
            login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
        ) VALUES (
            decode(repeat('33', 32), 'hex'), decode(repeat('44', 32), 'hex'),
            '2026-08-02 09:00:00+00', 0, NULL
        );
        INSERT INTO account_signup_attempts(
            login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
        ) VALUES (
            decode(repeat('55', 32), 'hex'), decode(repeat('66', 32), 'hex'),
            '2026-08-02 09:00:00+00', 3, '2026-08-02 10:00:00+00'
        );

        INSERT INTO pending_account_signups(
            id, normalized_email, display_name, workspace_name, password_hash,
            verification_verifier, expires_at, created_at, updated_at
        ) VALUES (
            'pas_pending', 'pending@example.test', 'Pending User', 'Pending Tenant',
            '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            decode(repeat('77', 32), 'hex'), '2027-08-03 10:00:00+00',
            '2026-08-03 10:00:00+00', '2026-08-03 11:00:00+00'
        );

        INSERT INTO workspace_membership_invitations(
            id, workspace_id, normalized_email, intended_membership_role,
            activation_verifier, status, created_by_account_id, created_by_workspace_user_id,
            expires_at
        ) VALUES (
            'winv_backfill', 'wsp_backfill', 'invitee@example.test', 'member',
            decode(repeat('88', 32), 'hex'), 'pending', 'acc_backfill', 'wusr_backfill',
            '2027-08-04 10:00:00+00'
        );
        "#,
    )
    .execute(pool)
    .await
    .expect("management backfill fixture");
}

#[sqlx::test(migrations = false)]
async fn management_identity_state_is_preserved_by_backfill(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_management_identity(&pool).await;

    sqlx::raw_sql(include_str!(
        "../migrations/20260817000005_backfill_identity_planes.sql"
    ))
    .execute(&pool)
    .await
    .expect("identity-plane backfill");

    let user: (String, String, i64, i64) = sqlx::query_as(
        "SELECT display_name, status, revision, security_revision FROM users WHERE id='usr_backfill'",
    )
    .fetch_one(&pool)
    .await
    .expect("management user");
    assert_eq!(user, ("Backfill Admin".into(), "active".into(), 3, 4));

    let credential: (String, i64, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT status, revision, last_used_at FROM user_credentials WHERE id='ucr_backfill'",
    )
    .fetch_one(&pool)
    .await
    .expect("management credential");
    assert_eq!(credential.0, "active");
    assert_eq!(credential.1, 2);
    assert!(credential.2.is_some());

    let identity_counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM users WHERE id='usr_backfill'),
            (SELECT count(*) FROM user_credentials WHERE user_id='usr_backfill'),
            (SELECT count(*) FROM tenant_user_mappings WHERE user_id='usr_backfill')",
    )
    .fetch_one(&pool)
    .await
    .expect("shared identity counts");
    assert_eq!(identity_counts, (1, 1, 2));

    let second_mapping: (String, String, String, i64, i64) = sqlx::query_as(
        "SELECT tenant_id, display_name, membership_role, revision, authorization_revision
         FROM tenant_user_mappings WHERE id='tum_second'",
    )
    .fetch_one(&pool)
    .await
    .expect("second tenant mapping");
    assert_eq!(
        second_mapping,
        (
            "tnt_second".into(),
            "Second Membership".into(),
            "member".into(),
            5,
            9,
        )
    );

    let active_session: (Option<String>, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT selected_tenant_id, revoked_at FROM user_sessions WHERE id='uss_active'",
    )
    .fetch_one(&pool)
    .await
    .expect("active session evidence");
    assert_eq!(active_session, (Some("tnt_backfill".into()), None));

    let revoked_reason: Option<String> =
        sqlx::query_scalar("SELECT revocation_reason FROM user_sessions WHERE id='uss_revoked'")
            .fetch_one(&pool)
            .await
            .expect("revoked session evidence");
    assert_eq!(revoked_reason.as_deref(), Some("logout"));

    let auth_attempts: i32 = sqlx::query_scalar(
        "SELECT attempts FROM user_auth_attempts WHERE login_fingerprint=decode(repeat('33', 32), 'hex')",
    )
    .fetch_one(&pool)
    .await
    .expect("authentication attempt");
    assert_eq!(auth_attempts, 0);

    let signup: (String, String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT email, tenant_name, consumed_at FROM pending_user_signups WHERE id='pus_pending'",
    )
    .fetch_one(&pool)
    .await
    .expect("pending signup");
    assert_eq!(
        signup,
        ("pending@example.test".into(), "Pending Tenant".into(), None)
    );

    let invitation: (String, String, String) = sqlx::query_as(
        "SELECT tenant_id, normalized_email, status FROM tenant_invitations WHERE id='tin_backfill'",
    )
    .fetch_one(&pool)
    .await
    .expect("tenant invitation");
    assert_eq!(
        invitation,
        (
            "tnt_backfill".into(),
            "invitee@example.test".into(),
            "pending".into()
        )
    );

    let failed_required_metrics: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_plane_parity_reports WHERE required AND NOT passed",
    )
    .fetch_one(&pool)
    .await
    .expect("required parity metrics");
    assert_eq!(failed_required_metrics, 0);
}

#[sqlx::test(migrations = false)]
async fn cutover_rechecks_parity_before_advancing_the_gate(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_management_identity(&pool).await;
    sqlx::raw_sql(include_str!(
        "../migrations/20260817000005_backfill_identity_planes.sql"
    ))
    .execute(&pool)
    .await
    .expect("identity-plane backfill");

    sqlx::raw_sql(include_str!(
        "../migrations/20260817000006_cutover_identity_planes.sql"
    ))
    .execute(&pool)
    .await
    .expect("identity-plane cutover");

    let phase: String =
        sqlx::query_scalar("SELECT phase FROM identity_plane_migration_gate WHERE singleton=TRUE")
            .fetch_one(&pool)
            .await
            .expect("cutover gate");
    assert_eq!(phase, "cutover");

    let failed_required_metrics: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_plane_parity_reports
         WHERE phase='cutover' AND required AND NOT passed",
    )
    .fetch_one(&pool)
    .await
    .expect("cutover parity reports");
    assert_eq!(failed_required_metrics, 0);
}

#[sqlx::test(migrations = false)]
async fn cutover_refuses_a_backfill_that_no_longer_has_parity(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_management_identity(&pool).await;
    sqlx::raw_sql(include_str!(
        "../migrations/20260817000005_backfill_identity_planes.sql"
    ))
    .execute(&pool)
    .await
    .expect("identity-plane backfill");

    sqlx::query("DELETE FROM user_identifiers WHERE id='uid_backfill'")
        .execute(&pool)
        .await
        .expect("introduce parity mismatch");
    let error = sqlx::raw_sql(include_str!(
        "../migrations/20260817000006_cutover_identity_planes.sql"
    ))
    .execute(&pool)
    .await
    .expect_err("cutover must refuse a mismatch");
    assert!(error.to_string().contains("parity check failed"));

    let phase: String =
        sqlx::query_scalar("SELECT phase FROM identity_plane_migration_gate WHERE singleton=TRUE")
            .fetch_one(&pool)
            .await
            .expect("backfilled gate");
    assert_eq!(phase, "backfilled");
}
