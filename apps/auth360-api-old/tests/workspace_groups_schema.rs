//! Schema-level guarantees for Workspace Groups.
//!
//! Cross-Workspace containment is enforced by composite foreign keys rather than by application
//! predicates, so these tests assert the database rejects foreign references directly. If they ever
//! start passing because a handler checks the Workspace, the guarantee has silently weakened: a
//! predicate can be forgotten in the next query, a constraint cannot.

use sqlx::PgPool;

/// Everything through this change's own expand migrations, stopping short of
/// backfill/cutover/cleanup - which retire the legacy Workspace Group tables this file tests.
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

/// Two Workspaces, each with one owner, and a Group owned by the first.
async fn seed_two_workspaces(pool: &PgPool) {
    sqlx::raw_sql(
        "INSERT INTO customer_workspaces(id,name) VALUES ('wsp_a','A'),('wsp_b','B');
         INSERT INTO accounts(id,display_name,status)
             VALUES ('acc_a','A','active'),('acc_b','B','active');
         INSERT INTO workspace_users(id,workspace_id,account_id,display_name,membership_role,status)
             VALUES ('wusr_a','wsp_a','acc_a','A','owner','active'),
                    ('wusr_b','wsp_b','acc_b','B','owner','active');
         INSERT INTO workspace_groups(
             id,workspace_id,name,slug,created_by_account_id,created_by_workspace_user_id)
             VALUES ('grp_a','wsp_a','Engineering','engineering','acc_a','wusr_a');",
    )
    .execute(pool)
    .await
    .expect("seed");
}

async fn add_member(
    pool: &PgPool,
    id: &str,
    workspace_id: &str,
    group_id: &str,
    workspace_user_id: &str,
    actor_account: &str,
    actor_user: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO workspace_group_members(
             id,workspace_id,group_id,workspace_user_id,
             created_by_account_id,created_by_workspace_user_id)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(group_id)
    .bind(workspace_user_id)
    .bind(actor_account)
    .bind(actor_user)
    .execute(pool)
    .await
    .map(|_| ())
}

#[sqlx::test(migrations = false)]
async fn group_membership_cannot_cross_a_workspace_boundary(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_two_workspaces(&pool).await;

    add_member(
        &pool, "gmb_ok", "wsp_a", "grp_a", "wusr_a", "acc_a", "wusr_a",
    )
    .await
    .expect("a User may join a Group in its own Workspace");

    // Claiming the Group's Workspace while naming a foreign User: the user-side composite key fails.
    let foreign_user = add_member(
        &pool, "gmb_x", "wsp_a", "grp_a", "wusr_b", "acc_a", "wusr_a",
    )
    .await
    .expect_err("a foreign User must not join");
    assert!(
        foreign_user.to_string().contains("workspace_user_id"),
        "expected the member composite foreign key to reject it, got: {foreign_user}"
    );

    // Claiming the User's Workspace while naming a foreign Group: the group-side key fails.
    let foreign_group = add_member(
        &pool, "gmb_y", "wsp_b", "grp_a", "wusr_b", "acc_b", "wusr_b",
    )
    .await
    .expect_err("a Group must not accept members from another Workspace");
    assert!(
        foreign_group.to_string().contains("group_id"),
        "expected the group composite foreign key to reject it, got: {foreign_group}"
    );
}

#[sqlx::test(migrations = false)]
async fn membership_is_not_duplicated(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_two_workspaces(&pool).await;
    add_member(
        &pool, "gmb_1", "wsp_a", "grp_a", "wusr_a", "acc_a", "wusr_a",
    )
    .await
    .expect("first add");

    add_member(
        &pool, "gmb_2", "wsp_a", "grp_a", "wusr_a", "acc_a", "wusr_a",
    )
    .await
    .expect_err("re-adding the same User must not create a second membership row");

    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_group_members
         WHERE group_id='grp_a' AND workspace_user_id='wusr_a'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(count, 1);
}

#[sqlx::test(migrations = false)]
async fn group_slugs_are_unique_only_within_their_workspace(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_two_workspaces(&pool).await;

    let reused = sqlx::raw_sql(
        "INSERT INTO workspace_groups(
             id,workspace_id,name,slug,created_by_account_id,created_by_workspace_user_id)
         VALUES ('grp_dup','wsp_a','Eng 2','engineering','acc_a','wusr_a');",
    )
    .execute(&pool)
    .await;
    assert!(
        reused.is_err(),
        "a slug must not repeat inside one Workspace"
    );

    // Two customers may both have an "engineering" Group.
    sqlx::raw_sql(
        "INSERT INTO workspace_groups(
             id,workspace_id,name,slug,created_by_account_id,created_by_workspace_user_id)
         VALUES ('grp_b','wsp_b','Engineering','engineering','acc_b','wusr_b');",
    )
    .execute(&pool)
    .await
    .expect("the same slug is available in another Workspace");
}

#[sqlx::test(migrations = false)]
async fn a_group_holds_at_most_one_active_assignment_per_client(pool: PgPool) {
    apply_through_expand(&pool).await;
    seed_two_workspaces(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config,created_by_account_id,created_by_workspace_user_id)
             VALUES ('rlm_a','wsp_a','a','A','https://a.example','{}'::jsonb,'acc_a','wusr_a');
         INSERT INTO oauth_clients(id,realm_id,workspace_id,name,client_type,token_endpoint_auth_method,grant_types,created_by_account_id,created_by_workspace_user_id)
             VALUES ('cli_a','rlm_a','wsp_a','A','confidential','client_secret_basic',ARRAY['authorization_code'],'acc_a','wusr_a');",
    )
    .execute(&pool)
    .await
    .expect("seed realm and client");

    let assign = |id: &'static str, status: &'static str, revoked: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(&format!(
                "INSERT INTO client_group_assignments(
                     id,workspace_id,realm_id,client_id,group_id,status,revoked_at,
                     created_by_account_id,created_by_workspace_user_id)
                 VALUES ($1,'wsp_a','rlm_a','cli_a','grp_a','{status}',{revoked},'acc_a','wusr_a')"
            ))
            .bind(id)
            .execute(&pool)
            .await
        }
    };

    assign("cga_1", "active", "NULL").await.expect("first");
    assign("cga_2", "active", "NULL")
        .await
        .expect_err("a Group must not hold two active assignments to one Client");

    // Revoked rows are history, so they do not collide with a later active assignment.
    assign("cga_3", "revoked", "NOW()").await.expect("revoked");
    assign("cga_4", "revoked", "NOW()")
        .await
        .expect("a second revoked row is allowed");
}
