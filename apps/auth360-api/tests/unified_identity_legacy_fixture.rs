use sqlx::PgPool;

/// Migrations that predate the unified identity schema. The cutover migration
/// removes the Operator and Realm-owned User storage entirely, so any test that
/// needs to observe pre-unification rows must stop before it.
async fn apply_pre_unification_migrations(pool: &PgPool) {
    let legacy_migrations = [
        include_str!("../migrations/20260807000001_create_todos.sql"),
        include_str!("../migrations/20260808000001_create_auth_kernel.sql"),
        include_str!("../migrations/20260808000002_add_admin_collection_indexes.sql"),
        include_str!("../migrations/20260809000001_establish_operator_access.sql"),
        include_str!("../migrations/20260809000002_add_console_session_vault.sql"),
        include_str!("../migrations/20260809000003_establish_principal_identity.sql"),
        include_str!("../migrations/20260811000001_establish_user_authentication.sql"),
        include_str!("../migrations/20260815000001_add_customer_onboarding_and_sharing.sql"),
    ];

    for (position, migration) in legacy_migrations.into_iter().enumerate() {
        sqlx::raw_sql(migration)
            .execute(pool)
            .await
            .unwrap_or_else(|error| panic!("legacy migration {position} failed: {error}"));
    }
}

#[sqlx::test(migrations = false)]
async fn unified_identity_legacy_fixture_loads(pool: PgPool) {
    apply_pre_unification_migrations(&pool).await;
    sqlx::raw_sql(include_str!("fixtures/unified_identity_legacy.sql"))
        .execute(&pool)
        .await
        .expect("the pre-unification identity fixture must remain loadable");
    sqlx::raw_sql(include_str!(
        "../migrations/20260815000002_add_unified_workspace_identity.sql"
    ))
    .execute(&pool)
    .await
    .expect("the unified identity schema must apply over populated legacy state");

    for _ in 0..2 {
        sqlx::query("SELECT backfill_unified_identity()")
            .execute(&pool)
            .await
            .expect("the unified identity backfill must be safely retryable");
    }

    let (operators, memberships, realm_users, invitations, audit_events): (
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM operator_principals),
            (SELECT COUNT(*) FROM customer_workspace_memberships),
            (SELECT COUNT(*) FROM users),
            (SELECT COUNT(*) FROM pending_management_invitations),
            (SELECT COUNT(*) FROM audit_events)",
    )
    .fetch_one(&pool)
    .await
    .expect("fixture coverage counts must be queryable");

    assert_eq!(operators, 2);
    assert_eq!(memberships, 3);
    assert_eq!(realm_users, 3);
    assert_eq!(invitations, 1);
    assert_eq!(audit_events, 2);

    let shared_email_rows: i64 = sqlx::query_scalar(
        "SELECT
            (SELECT COUNT(*) FROM operator_email_identifiers WHERE normalized_email='shared@example.test')
            +
            (SELECT COUNT(*) FROM user_identifiers WHERE normalized_value='shared@example.test')",
    )
    .fetch_one(&pool)
    .await
    .expect("duplicate email-text coverage must be queryable");

    assert_eq!(shared_email_rows, 3);

    let (accounts, workspace_users, realm_subjects, migrated_roles, migrated_grants): (
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM accounts),
            (SELECT COUNT(*) FROM workspace_users),
            (SELECT COUNT(*) FROM realm_user_subjects),
            (SELECT COUNT(*) FROM workspace_user_role_assignments),
            (SELECT COUNT(*) FROM workspace_user_management_grants)",
    )
    .fetch_one(&pool)
    .await
    .expect("unified backfill counts must be queryable");

    assert_eq!(accounts, 5);
    // Three claim-required Realm Users plus the Operator memberships; the
    // platform administrator also receives the reserved platform Workspace User.
    assert_eq!(workspace_users, 7);
    assert_eq!(realm_subjects, 3);
    assert_eq!(migrated_roles, 2);
    assert_eq!(migrated_grants, 1);

    let (verified_shared_email, unverified_shared_email, collision_groups): (i64, i64, i64) =
        sqlx::query_as(
            "SELECT
                (SELECT COUNT(*) FROM account_identifiers
                    WHERE normalized_value='shared@example.test' AND verified_at IS NOT NULL),
                (SELECT COUNT(*) FROM account_identifiers
                    WHERE normalized_value='shared@example.test' AND verified_at IS NULL),
                (SELECT bounded_count FROM unified_identity_migration_reports
                    WHERE metric='duplicate_email_text_groups')",
        )
        .fetch_one(&pool)
        .await
        .expect("proof-driven email migration counts must be queryable");

    assert_eq!(verified_shared_email, 1);
    assert_eq!(unverified_shared_email, 2);
    assert_eq!(collision_groups, 1);
}

/// Everything through the point where the legacy Workspace-owned tables this test seeds still
/// exist, plus this change's own expand migrations (so the new `users` table's constraints can be
/// checked) - but stopping short of backfill/cutover/cleanup, which retire those legacy tables.
async fn apply_through_expand(pool: &PgPool) {
    apply_pre_unification_migrations(pool).await;
    for (position, migration) in [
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

#[sqlx::test(migrations = false)]
async fn unified_identity_constraints_fail_closed_after_cutover(pool: PgPool) {
    apply_through_expand(&pool).await;
    sqlx::raw_sql(
        r#"
        INSERT INTO customer_workspaces(id,name) VALUES
            ('wsp_constraint_a','Constraint A'),
            ('wsp_constraint_b','Constraint B');
        INSERT INTO accounts(id,display_name,status) VALUES
            ('acc_constraint_a','Account A','active'),
            ('acc_constraint_b','Account B','active');
        INSERT INTO workspace_users(
            id,workspace_id,account_id,display_name,membership_role,status
        ) VALUES
            ('wusr_constraint_a','wsp_constraint_a','acc_constraint_a','User A','owner','active'),
            ('wusr_constraint_b','wsp_constraint_b','acc_constraint_b','User B','owner','active');
        INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config) VALUES
            ('rlm_constraint_a','wsp_constraint_a','constraint-a','Realm A','https://constraint.test/a','{}'),
            ('rlm_constraint_b','wsp_constraint_b','constraint-b','Realm B','https://constraint.test/b','{}');
        INSERT INTO oauth_clients(
            id,realm_id,workspace_id,name,client_type,token_endpoint_auth_method,grant_types
        ) VALUES
            ('cli_constraint_a','rlm_constraint_a','wsp_constraint_a','Client A','public','none',ARRAY['authorization_code']),
            ('cli_constraint_b','rlm_constraint_b','wsp_constraint_b','Client B','public','none',ARRAY['authorization_code']);
        INSERT INTO realm_user_subjects(
            subject_id,workspace_id,realm_id,workspace_user_id,status
        ) VALUES
            ('usr_constraint_a','wsp_constraint_a','rlm_constraint_a','wusr_constraint_a','active');
        "#,
    )
    .execute(&pool)
    .await
    .expect("same-Workspace unified seed must be valid");

    let duplicate_membership = sqlx::query(
        "INSERT INTO workspace_users(
            id,workspace_id,account_id,display_name,membership_role,status
         ) VALUES('wusr_constraint_duplicate','wsp_constraint_a','acc_constraint_a','Duplicate','member','active')",
    )
    .execute(&pool)
    .await;
    assert!(duplicate_membership.is_err());

    let cross_workspace_subject = sqlx::query(
        "INSERT INTO realm_user_subjects(
            subject_id,workspace_id,realm_id,workspace_user_id,status
         ) VALUES('usr_constraint_cross','wsp_constraint_a','rlm_constraint_a','wusr_constraint_b','active')",
    )
    .execute(&pool)
    .await;
    assert!(cross_workspace_subject.is_err());

    let cross_workspace_assignment = sqlx::query(
        "INSERT INTO client_user_assignments(
            id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,
            created_by_account_id,created_by_workspace_user_id
         ) VALUES(
            'cua_constraint_cross','wsp_constraint_b','rlm_constraint_b','cli_constraint_b',
            'wusr_constraint_a','usr_constraint_a','acc_constraint_b','wusr_constraint_b'
         )",
    )
    .execute(&pool)
    .await;
    assert!(cross_workspace_assignment.is_err());

    sqlx::query(
        "INSERT INTO account_identifiers(
            id,account_id,value,normalized_value,is_primary,verified_at
         ) VALUES('aei_constraint_verified','acc_constraint_a','same@example.test',
            'same@example.test',TRUE,NOW())",
    )
    .execute(&pool)
    .await
    .expect("first verified identity must be accepted");
    sqlx::query(
        "INSERT INTO account_identifiers(
            id,account_id,value,normalized_value,is_primary
         ) VALUES('aei_constraint_unverified','acc_constraint_b','same@example.test',
            'same@example.test',FALSE)",
    )
    .execute(&pool)
    .await
    .expect("unverified matching email text must remain a distinct identity");
    let unsafe_verified_merge = sqlx::query(
        "UPDATE account_identifiers SET verified_at=NOW(),is_primary=TRUE
         WHERE id='aei_constraint_unverified'",
    )
    .execute(&pool)
    .await;
    assert!(unsafe_verified_merge.is_err());

    // The pre-unification identity tables must be gone. The expand-phase `users`,
    // `user_identifiers`, `user_sessions`, and `user_auth_attempts` tables are the *new*
    // management plane, not the retired Realm-owned model; they share a name but have
    // different schemas and CHECK constraints.
    let retired: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables
         WHERE table_schema='public' AND table_name = ANY($1)
         ORDER BY table_name",
    )
    .bind(
        &[
            "operator_principals",
            "operator_credentials",
            "operator_sessions",
            "principals",
            "user_password_credentials",
            "user_authentication_interactions",
        ][..],
    )
    .fetch_all(&pool)
    .await
    .expect("retired identity storage must be queryable from the catalog");
    assert!(
        retired.is_empty(),
        "cutover must leave exactly one human identity model, found: {retired:?}"
    );

    // The new management tables must exist with the new prefix-checking constraints.
    let management_users: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.table_constraints
         WHERE table_name = 'users' AND constraint_name LIKE '%check%'",
    )
    .fetch_one(&pool)
    .await
    .expect("management users table must have constraints");
    assert!(
        management_users > 0,
        "management users table must have CHECK constraints"
    );
}

#[sqlx::test(migrations = false)]
async fn populated_legacy_database_migrates_without_merging_email_text(pool: PgPool) {
    apply_pre_unification_migrations(&pool).await;
    sqlx::raw_sql(include_str!("fixtures/unified_identity_legacy.sql"))
        .execute(&pool)
        .await
        .expect("legacy fixture must load before unification");
    sqlx::raw_sql(include_str!(
        "../migrations/20260815000002_add_unified_workspace_identity.sql"
    ))
    .execute(&pool)
    .await
    .expect("populated legacy state must migrate to the unified schema");

    let (accounts, claim_accounts, audit_attributions, migrated_sessions): (i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT
                (SELECT COUNT(*) FROM accounts),
                (SELECT COUNT(*) FROM accounts WHERE status='claim_required'),
                (SELECT COUNT(*) FROM audit_event_legacy_identity_provenance),
                (SELECT COUNT(*) FROM account_sessions
                    WHERE authentication_method='legacy_exchange')",
        )
        .fetch_one(&pool)
        .await
        .expect("populated migration counts must be queryable");

    assert_eq!(accounts, 5);
    assert_eq!(claim_accounts, 3);
    assert_eq!(audit_attributions, 2);
    assert_eq!(migrated_sessions, 1);

    let migrated_audit_columns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events
         WHERE workspace_id IS NOT NULL
           AND (actor_account_id IS NOT NULL OR actor_realm_subject_id IS NOT NULL)",
    )
    .fetch_one(&pool)
    .await
    .expect("unified audit compatibility references must be queryable");
    assert_eq!(migrated_audit_columns, 2);

    let permission_parity: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (
            SELECT old.role_id,canonical_management_permission_code(old.permission_code)
            FROM operator_role_permissions old
            EXCEPT
            SELECT role_id,permission_code FROM management_role_permissions
            WHERE role_id<>'rol_workspace_owner'
         ) AND NOT EXISTS (
            SELECT role_id,permission_code FROM management_role_permissions
            WHERE role_id<>'rol_workspace_owner'
            EXCEPT
            SELECT old.role_id,canonical_management_permission_code(old.permission_code)
            FROM operator_role_permissions old
         )",
    )
    .fetch_one(&pool)
    .await
    .expect("role permission parity must be queryable");
    assert!(permission_parity);
}
