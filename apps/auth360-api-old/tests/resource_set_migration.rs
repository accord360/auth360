//! Resource-set schema and backfill.
//!
//! The backfill has to be exercised against assignments that already exist, so these apply the
//! migrations in two stages: everything up to the resource-set work, then a fixture, then the
//! resource-set migrations themselves.

use sqlx::PgPool;

/// Every migration that predates the resource-set work.
async fn apply_pre_resource_set_migrations(pool: &PgPool) {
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
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::raw_sql(migration)
            .execute(pool)
            .await
            .unwrap_or_else(|error| {
                panic!("pre-resource-set migration {position} failed: {error}")
            });
    }
}

async fn apply_resource_set_migrations(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(include_str!(
        "../migrations/20260816000003_add_resource_sets.sql"
    ))
    .execute(pool)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/20260816000004_backfill_resource_sets.sql"
    ))
    .execute(pool)
    .await?;
    Ok(())
}

/// One Workspace, one Realm, one Client, and several single-target role assignments that repeat
/// the same target — the shape deduplication has to collapse.
async fn seed_single_target_assignments(pool: &PgPool) {
    sqlx::raw_sql(
        "INSERT INTO customer_workspaces(id,name) VALUES ('wsp_m','M');
         INSERT INTO accounts(id,display_name,status) VALUES ('acc_m','M','active');
         INSERT INTO workspace_users(id,workspace_id,account_id,display_name,membership_role,status)
             VALUES ('wusr_m1','wsp_m','acc_m','One','owner','active');
         INSERT INTO accounts(id,display_name,status) VALUES ('acc_n','N','active');
         INSERT INTO workspace_users(id,workspace_id,account_id,display_name,membership_role,status)
             VALUES ('wusr_m2','wsp_m','acc_n','Two','member','active');
         INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config,
                            created_by_account_id,created_by_workspace_user_id)
             VALUES ('rlm_m','wsp_m','m','M','https://m.example','{}'::jsonb,'acc_m','wusr_m1');
         INSERT INTO oauth_clients(id,realm_id,workspace_id,name,client_type,
                            token_endpoint_auth_method,grant_types,
                            created_by_account_id,created_by_workspace_user_id)
             VALUES ('cli_m','rlm_m','wsp_m','M','confidential','client_secret_basic',
                     ARRAY['authorization_code'],'acc_m','wusr_m1');
         -- Two Users, same Realm target: must collapse to one generated set.
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type,realm_id)
             VALUES ('wra_r1','wsp_m','wusr_m1','rol_realm_administrator','realm','rlm_m'),
                    ('wra_r2','wsp_m','wusr_m2','rol_realm_administrator','realm','rlm_m');
         -- One Client target.
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type,realm_id,client_id)
             VALUES ('wra_c1','wsp_m','wusr_m2','rol_developer','client','rlm_m','cli_m');
         -- One Workspace-wide target.
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type)
             VALUES ('wra_w1','wsp_m','wusr_m1','rol_workspace_owner','workspace');",
    )
    .execute(pool)
    .await
    .expect("seed assignments");
}

#[sqlx::test(migrations = false)]
async fn backfill_maps_every_assignment_and_deduplicates_by_target(pool: PgPool) {
    apply_pre_resource_set_migrations(&pool).await;
    seed_single_target_assignments(&pool).await;
    apply_resource_set_migrations(&pool)
        .await
        .expect("resource-set migrations");

    // Nothing live is left without a set.
    let unmapped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_user_role_assignments
         WHERE resource_set_id IS NULL AND target_type <> 'platform' AND revoked_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unmapped, 0);

    // The two Realm assignments share one generated set rather than getting one each.
    let realm_sets: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT resource_set_id FROM workspace_user_role_assignments
         WHERE id IN ('wra_r1','wra_r2')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        realm_sets.len(),
        1,
        "identical single-target assignments must collapse to one set"
    );

    // Workspace-wide lands on the built-in set, not a generated one.
    let built_in: bool = sqlx::query_scalar(
        "SELECT s.built_in FROM workspace_user_role_assignments a
         JOIN workspace_resource_sets s ON s.id=a.resource_set_id
         WHERE a.id='wra_w1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(built_in, "a workspace target uses the built-in set");

    // The Realm and Client targets produced distinct sets with the right binding shape.
    let binding: (String, String, Option<String>) = sqlx::query_as(
        "SELECT b.target_type,b.selector,b.client_id
         FROM workspace_user_role_assignments a
         JOIN workspace_resource_set_bindings b ON b.resource_set_id=a.resource_set_id
         WHERE a.id='wra_c1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(binding.0, "client");
    assert_eq!(binding.1, "exact");
    assert_eq!(binding.2.as_deref(), Some("cli_m"));
}

/// The API applies pending migrations on startup, so a second application must be harmless.
#[sqlx::test(migrations = false)]
async fn the_backfill_is_safe_to_apply_twice(pool: PgPool) {
    apply_pre_resource_set_migrations(&pool).await;
    seed_single_target_assignments(&pool).await;
    apply_resource_set_migrations(&pool).await.expect("first");

    let sets_before: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_resource_sets")
        .fetch_one(&pool)
        .await
        .unwrap();

    sqlx::raw_sql(include_str!(
        "../migrations/20260816000004_backfill_resource_sets.sql"
    ))
    .execute(&pool)
    .await
    .expect("re-applying the backfill must not fail");

    let sets_after: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_resource_sets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        sets_before, sets_after,
        "re-applying the backfill must not create duplicate sets"
    );
}

#[sqlx::test(migrations = false)]
async fn binding_selectors_reject_malformed_combinations(pool: PgPool) {
    apply_pre_resource_set_migrations(&pool).await;
    apply_resource_set_migrations(&pool)
        .await
        .expect("resource-set migrations");
    sqlx::raw_sql(
        "INSERT INTO customer_workspaces(id,name) VALUES ('wsp_b','B');
         INSERT INTO accounts(id,display_name,status) VALUES ('acc_b','B','active');
         INSERT INTO workspace_users(id,workspace_id,account_id,display_name,membership_role,status)
             VALUES ('wusr_b','wsp_b','acc_b','B','owner','active');
         INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config,
                            created_by_account_id,created_by_workspace_user_id)
             VALUES ('rlm_b','wsp_b','b','B','https://b.example','{}'::jsonb,'acc_b','wusr_b');
         INSERT INTO workspace_resource_sets(id,workspace_id,name) VALUES ('rsc_b','wsp_b','Set');",
    )
    .execute(&pool)
    .await
    .expect("seed");

    let bind = |id: &'static str,
                target: &'static str,
                selector: &'static str,
                realm: Option<&'static str>,
                client: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO workspace_resource_set_bindings(
                    id,resource_set_id,workspace_id,target_type,selector,realm_id,client_id)
                 VALUES ($1,'rsc_b','wsp_b',$2,$3,$4,$5)",
            )
            .bind(id)
            .bind(target)
            .bind(selector)
            .bind(realm)
            .bind(client)
            .execute(&pool)
            .await
        }
    };

    bind("rsb_ok", "realm", "exact", Some("rlm_b"), None)
        .await
        .expect("an exact realm binding names its realm");
    bind("rsb_all", "realm", "all", None, None)
        .await
        .expect("an all binding names nothing");

    bind("rsb_x1", "realm", "exact", None, None)
        .await
        .expect_err("an exact realm binding without a realm must be rejected");
    bind("rsb_x2", "realm", "all", Some("rlm_b"), None)
        .await
        .expect_err("an all binding carrying a realm must be rejected");
    bind("rsb_x3", "client", "exact", None, Some("cli_b"))
        .await
        .expect_err("an exact client binding must name its realm too");

    // realm_id and group_id are validated by composite foreign keys; client_id must be too, or a
    // typo silently creates a binding that grants nothing and reports success.
    bind(
        "rsb_x4",
        "client",
        "exact",
        Some("rlm_b"),
        Some("cli_absent"),
    )
    .await
    .expect_err("a binding must not name a Client that does not exist");
}

#[sqlx::test(migrations = false)]
async fn custom_roles_are_workspace_scoped_and_built_ins_are_not(pool: PgPool) {
    apply_pre_resource_set_migrations(&pool).await;
    apply_resource_set_migrations(&pool)
        .await
        .expect("resource-set migrations");
    sqlx::raw_sql(
        "INSERT INTO customer_workspaces(id,name) VALUES ('wsp_1','One'),('wsp_2','Two');",
    )
    .execute(&pool)
    .await
    .expect("seed");

    // The same custom code in two Workspaces is fine.
    sqlx::raw_sql(
        "INSERT INTO management_roles(id,code,name,workspace_id,built_in)
         VALUES ('rol_x1','billing_admin','Billing','wsp_1',FALSE),
                ('rol_x2','billing_admin','Billing','wsp_2',FALSE);",
    )
    .execute(&pool)
    .await
    .expect("custom role codes are unique per workspace, not globally");

    // Twice in one Workspace is not.
    sqlx::raw_sql(
        "INSERT INTO management_roles(id,code,name,workspace_id,built_in)
         VALUES ('rol_x3','billing_admin','Billing','wsp_1',FALSE);",
    )
    .execute(&pool)
    .await
    .expect_err("a custom role code repeats within one workspace");

    // A built-in role must not become Workspace-owned: that would hide it from other Workspaces
    // and silently narrow authority that is meant to be global.
    sqlx::raw_sql("UPDATE management_roles SET workspace_id='wsp_1' WHERE code='auditor';")
        .execute(&pool)
        .await
        .expect_err("a built-in role cannot be workspace-owned");

    // Both new built-in roles are present and composed.
    let counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT r.code, count(p.permission_code)
         FROM management_roles r
         JOIN management_role_permissions p ON p.role_id=r.id
         WHERE r.code IN ('client_admin','group_admin')
         GROUP BY r.code ORDER BY r.code",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(counts.len(), 2, "both new built-in roles are seeded");
    for (code, permissions) in counts {
        assert!(permissions > 0, "{code} has no permissions");
    }
}
