//! Effective-permission parity between the single-target path and the resource-set path.
//!
//! This is the gate the design puts in front of dropping `target_type`, `realm_id`, and
//! `client_id`. For every Workspace User, the set of `(permission, resource)` pairs the old path
//! resolves must equal the set the new path resolves. A difference in either direction is a bug:
//! extra pairs are privilege widening, missing pairs are an outage.

use sqlx::PgPool;
use std::collections::BTreeSet;

/// Parity compares the single-target path against the resource-set path, so it has to run while
/// both still exist — that is, after the backfill and before the migration that drops
/// `target_type`, `realm_id`, and `client_id`.
async fn apply_migrations_through_backfill(pool: &PgPool) {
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
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::raw_sql(migration)
            .execute(pool)
            .await
            .unwrap_or_else(|error| panic!("migration {position} failed: {error}"));
    }
}

/// Assignments across all four target shapes, so parity is exercised on each.
async fn seed(pool: &PgPool) {
    sqlx::raw_sql(
        "INSERT INTO customer_workspaces(id,name) VALUES ('wsp_p','P');
         INSERT INTO accounts(id,display_name,status)
             VALUES ('acc_a','A','active'),('acc_b','B','active'),('acc_c','C','active');
         INSERT INTO workspace_users(id,workspace_id,account_id,display_name,membership_role,status)
             VALUES ('wusr_a','wsp_p','acc_a','A','member','active'),
                    ('wusr_b','wsp_p','acc_b','B','member','active'),
                    ('wusr_c','wsp_p','acc_c','C','member','active');
         INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config,
                            created_by_account_id,created_by_workspace_user_id)
             VALUES ('rlm_1','wsp_p','r1','R1','https://r1.example','{}'::jsonb,'acc_a','wusr_a'),
                    ('rlm_2','wsp_p','r2','R2','https://r2.example','{}'::jsonb,'acc_a','wusr_a');
         INSERT INTO oauth_clients(id,realm_id,workspace_id,name,client_type,
                            token_endpoint_auth_method,grant_types,
                            created_by_account_id,created_by_workspace_user_id)
             VALUES ('cli_1','rlm_1','wsp_p','C1','confidential','client_secret_basic',
                     ARRAY['authorization_code'],'acc_a','wusr_a'),
                    ('cli_2','rlm_2','wsp_p','C2','confidential','client_secret_basic',
                     ARRAY['authorization_code'],'acc_a','wusr_a');
         -- Workspace-wide, Realm-scoped, and Client-scoped assignments.
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type)
             VALUES ('wra_w','wsp_p','wusr_a','rol_workspace_owner','workspace');
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type,realm_id)
             VALUES ('wra_r','wsp_p','wusr_b','rol_realm_administrator','realm','rlm_1');
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type,realm_id,client_id)
             VALUES ('wra_c','wsp_p','wusr_c','rol_developer','client','rlm_1','cli_1');
         -- A revoked assignment must contribute to neither path.
         INSERT INTO workspace_user_role_assignments(
             id,workspace_id,workspace_user_id,role_id,target_type,realm_id,revoked_at)
             VALUES ('wra_x','wsp_p','wusr_c','rol_realm_administrator','realm','rlm_2',NOW());",
    )
    .execute(pool)
    .await
    .expect("seed");
}

/// Authority as `(user, permission, kind, resource)` rows.
///
/// Realm-reach and Client-reach are computed as separate relations and unioned, never as a cross
/// product. A single query joining both would emit one row per realm x client pair, and the two
/// paths build that product differently — which reads as a parity failure caused purely by join
/// shape rather than by any difference in authority.
async fn single_target_pairs(pool: &PgPool) -> BTreeSet<(String, String, String, String)> {
    sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT a.workspace_user_id, rp.permission_code, 'realm', r.id
         FROM workspace_user_role_assignments a
         JOIN management_role_permissions rp ON rp.role_id = a.role_id
         JOIN realms r ON r.workspace_id = a.workspace_id
          AND (a.target_type = 'workspace'
               OR (a.target_type IN ('realm','client') AND r.id = a.realm_id))
         WHERE a.workspace_id = $1 AND a.revoked_at IS NULL AND a.target_type <> 'platform'
         UNION
         SELECT a.workspace_user_id, rp.permission_code, 'client', c.id
         FROM workspace_user_role_assignments a
         JOIN management_role_permissions rp ON rp.role_id = a.role_id
         JOIN oauth_clients c ON c.workspace_id = a.workspace_id
          AND (a.target_type = 'workspace'
               OR (a.target_type = 'realm' AND c.realm_id = a.realm_id)
               OR (a.target_type = 'client' AND c.id = a.client_id))
         WHERE a.workspace_id = $1 AND a.revoked_at IS NULL AND a.target_type <> 'platform'",
    )
    .bind("wsp_p")
    .fetch_all(pool)
    .await
    .expect("single-target pairs")
    .into_iter()
    .collect()
}

/// The same authority, resolved through `resource_set_id` and its bindings.
async fn resource_set_pairs(pool: &PgPool) -> BTreeSet<(String, String, String, String)> {
    sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT a.workspace_user_id, rp.permission_code, 'realm', r.id
         FROM workspace_user_role_assignments a
         JOIN management_role_permissions rp ON rp.role_id = a.role_id
         JOIN workspace_resource_set_bindings b
           ON b.resource_set_id = a.resource_set_id AND b.workspace_id = a.workspace_id
         JOIN realms r ON r.workspace_id = b.workspace_id
          AND ((b.selector = 'all' AND b.target_type IN ('workspace','realm'))
               OR (b.selector = 'exact' AND b.target_type IN ('realm','client')
                   AND r.id = b.realm_id))
         WHERE a.workspace_id = $1 AND a.revoked_at IS NULL AND a.resource_set_id IS NOT NULL
         UNION
         SELECT a.workspace_user_id, rp.permission_code, 'client', c.id
         FROM workspace_user_role_assignments a
         JOIN management_role_permissions rp ON rp.role_id = a.role_id
         JOIN workspace_resource_set_bindings b
           ON b.resource_set_id = a.resource_set_id AND b.workspace_id = a.workspace_id
         JOIN oauth_clients c ON c.workspace_id = b.workspace_id
          AND ((b.selector = 'all' AND b.target_type IN ('workspace','client'))
               OR (b.selector = 'exact' AND b.target_type = 'realm' AND c.realm_id = b.realm_id)
               OR (b.selector = 'exact' AND b.target_type = 'client' AND c.id = b.client_id))
         WHERE a.workspace_id = $1 AND a.revoked_at IS NULL AND a.resource_set_id IS NOT NULL",
    )
    .bind("wsp_p")
    .fetch_all(pool)
    .await
    .expect("resource-set pairs")
    .into_iter()
    .collect()
}

#[sqlx::test(migrations = false)]
async fn both_paths_resolve_identical_permission_resource_pairs(pool: PgPool) {
    apply_migrations_through_backfill(&pool).await;
    seed(&pool).await;
    // Re-run the backfill so the seeded assignments land on sets. It is idempotent.
    sqlx::raw_sql(include_str!(
        "../migrations/20260816000004_backfill_resource_sets.sql"
    ))
    .execute(&pool)
    .await
    .expect("backfill");

    let old = single_target_pairs(&pool).await;
    let new = resource_set_pairs(&pool).await;

    let widened: Vec<_> = new.difference(&old).collect();
    let lost: Vec<_> = old.difference(&new).collect();

    assert!(
        widened.is_empty(),
        "resource sets grant {} pair(s) the single-target path did not: {widened:?}",
        widened.len()
    );
    assert!(
        lost.is_empty(),
        "resource sets lose {} pair(s) the single-target path granted: {lost:?}",
        lost.len()
    );
    assert!(!old.is_empty(), "the fixture must resolve something at all");
}

/// The parity query is only meaningful if it can actually fail. Widen one set and confirm the
/// comparison notices — otherwise a bug in the query would read as passing parity.
#[sqlx::test(migrations = false)]
async fn the_parity_check_detects_a_widened_set(pool: PgPool) {
    apply_migrations_through_backfill(&pool).await;
    seed(&pool).await;
    sqlx::raw_sql(include_str!(
        "../migrations/20260816000004_backfill_resource_sets.sql"
    ))
    .execute(&pool)
    .await
    .expect("backfill");

    // Give the Realm-scoped assignment a second Realm it never had.
    sqlx::raw_sql(
        "INSERT INTO workspace_resource_set_bindings(
             id,resource_set_id,workspace_id,target_type,selector,realm_id)
         SELECT 'rsb_widen', a.resource_set_id, a.workspace_id, 'realm', 'exact', 'rlm_2'
         FROM workspace_user_role_assignments a WHERE a.id='wra_r';",
    )
    .execute(&pool)
    .await
    .expect("widen");

    let old = single_target_pairs(&pool).await;
    let new = resource_set_pairs(&pool).await;
    assert!(
        !new.difference(&old).collect::<Vec<_>>().is_empty(),
        "a widened resource set must break parity"
    );
}
