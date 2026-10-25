//! Cutover authority-parity fixtures (12.5).
//!
//! The migration-history tests prove row *counts* match between legacy and new tables. That
//! leaves open whether the *authority* a migrated User actually resolves to — the permission set
//! `effective_permissions` computes for a Tenant — is the same set the legacy role/grant tables
//! would have conferred. This seeds legacy Workspace role and Group role assignments, runs the
//! real backfill migration, and asserts the migrated User's resolved permissions are exactly the
//! legacy role's permission set: not a subset (lost authority) and not a superset (granted more
//! than parity allows).

use sqlx::PgPool;

use crate::management_authorization::effective_permissions;

async fn apply_through_migration_control(pool: &PgPool) {
    for migration in [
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
    ] {
        sqlx::raw_sql(migration)
            .execute(pool)
            .await
            .expect("pre-backfill migration");
    }
}

async fn run_backfill_and_cutover(pool: &PgPool) {
    sqlx::raw_sql(include_str!(
        "../migrations/20260817000005_backfill_identity_planes.sql"
    ))
    .execute(pool)
    .await
    .expect("identity-plane backfill");
    sqlx::raw_sql(include_str!(
        "../migrations/20260817000006_cutover_identity_planes.sql"
    ))
    .execute(pool)
    .await
    .expect("identity-plane cutover");
}

/// The two migrations after cutover: making the legacy Workspace linkage on Realm-owned tables
/// nullable, then dropping the legacy schema outright. Kept separate from
/// [`run_backfill_and_cutover`] because the authority-parity tests above need the legacy tables
/// cleanup removes to still exist when they query them.
async fn run_cleanup(pool: &PgPool) {
    sqlx::raw_sql(include_str!(
        "../migrations/20260817000007_prepare_realm_configuration_cutover.sql"
    ))
    .execute(pool)
    .await
    .expect("realm configuration cutover preparation");
    sqlx::raw_sql(include_str!(
        "../migrations/20260817000008_cleanup_identity_planes.sql"
    ))
    .execute(pool)
    .await
    .expect("identity-plane cleanup");
}

/// A Tenant, a resource set, a directly role-assigned owner, and a Group-role-assigned member —
/// the two ways legacy authority reaches a Workspace User.
async fn seed_legacy_authority(pool: &PgPool) {
    sqlx::raw_sql(
        r#"
        INSERT INTO customer_workspaces(id, name) VALUES ('wsp_parity', 'Parity Tenant');

        INSERT INTO accounts(id, display_name, status)
        VALUES
            ('acc_parity_owner', 'Parity Owner', 'active'),
            ('acc_parity_member', 'Parity Member', 'active'),
            ('acc_parity_bystander', 'Parity Bystander', 'active');

        INSERT INTO workspace_users(
            id, workspace_id, account_id, display_name, membership_role, status
        ) VALUES
            ('wusr_parity_owner', 'wsp_parity', 'acc_parity_owner', 'Parity Owner', 'owner', 'active'),
            ('wusr_parity_member', 'wsp_parity', 'acc_parity_member', 'Parity Member', 'member', 'active'),
            ('wusr_parity_bystander', 'wsp_parity', 'acc_parity_bystander', 'Parity Bystander', 'member', 'active');

        INSERT INTO workspace_resource_sets(id, workspace_id, name)
        VALUES ('rsc_parity', 'wsp_parity', 'Parity Set');

        -- Direct role assignment: the owner administers Groups.
        INSERT INTO workspace_user_role_assignments(
            id, workspace_id, workspace_user_id, role_id, resource_set_id, created_by_account_id
        ) VALUES (
            'wra_parity_owner', 'wsp_parity', 'wusr_parity_owner',
            'rol_group_administrator', 'rsc_parity', 'acc_parity_owner'
        );

        -- Group-derived role assignment: the member administers Clients only through the Group.
        INSERT INTO workspace_groups(
            id, workspace_id, name, slug, created_by_account_id, created_by_workspace_user_id
        ) VALUES (
            'grp_parity', 'wsp_parity', 'Client Admins', 'client-admins',
            'acc_parity_owner', 'wusr_parity_owner'
        );
        INSERT INTO workspace_group_members(
            id, workspace_id, group_id, workspace_user_id,
            created_by_account_id, created_by_workspace_user_id
        ) VALUES (
            'gmb_parity', 'wsp_parity', 'grp_parity', 'wusr_parity_member',
            'acc_parity_owner', 'wusr_parity_owner'
        );
        INSERT INTO workspace_group_role_assignments(
            id, workspace_id, group_id, role_id, resource_set_id, created_by_account_id
        ) VALUES (
            'gra_parity', 'wsp_parity', 'grp_parity',
            'rol_client_administrator', 'rsc_parity', 'acc_parity_owner'
        );
        "#,
    )
    .execute(pool)
    .await
    .expect("legacy authority fixture");
}

/// The owner's *direct* role assignment resolves to exactly the legacy role's permission set —
/// neither less (lost authority) nor more (migration-granted authority the legacy system never
/// conferred).
#[sqlx::test(migrations = false)]
async fn direct_role_assignment_resolves_to_exactly_its_legacy_permission_set(pool: PgPool) {
    apply_through_migration_control(&pool).await;
    seed_legacy_authority(&pool).await;

    let expected: std::collections::BTreeSet<String> = sqlx::query_scalar(
        "SELECT permission_code FROM management_role_permissions WHERE role_id='rol_group_administrator'",
    )
    .fetch_all(&pool)
    .await
    .expect("legacy role permissions")
    .into_iter()
    .collect();
    assert!(
        !expected.is_empty(),
        "the fixture role must actually carry permissions or this test proves nothing"
    );

    run_backfill_and_cutover(&pool).await;

    let mut connection = pool.acquire().await.unwrap();
    let resolved = effective_permissions(&mut connection, "tnt_parity", "usr_parity_owner")
        .await
        .unwrap();
    assert_eq!(
        resolved, expected,
        "a direct role assignment must migrate to exactly its legacy permission set"
    );
}

/// The member holds no direct assignment; their only authority is through the Group. The migrated
/// Group-derived resolution must match the legacy Group role's permission set exactly, and must
/// not also carry the owner's direct-assignment permissions.
#[sqlx::test(migrations = false)]
async fn group_derived_authority_resolves_to_exactly_its_legacy_permission_set(pool: PgPool) {
    apply_through_migration_control(&pool).await;
    seed_legacy_authority(&pool).await;

    let expected: std::collections::BTreeSet<String> = sqlx::query_scalar(
        "SELECT permission_code FROM management_role_permissions WHERE role_id='rol_client_administrator'",
    )
    .fetch_all(&pool)
    .await
    .expect("legacy role permissions")
    .into_iter()
    .collect();
    let owner_only: std::collections::BTreeSet<String> = sqlx::query_scalar(
        "SELECT permission_code FROM management_role_permissions WHERE role_id='rol_group_administrator'
         AND permission_code NOT IN (
            SELECT permission_code FROM management_role_permissions WHERE role_id='rol_client_administrator'
         )",
    )
    .fetch_all(&pool)
    .await
    .expect("owner-only legacy permissions")
    .into_iter()
    .collect();
    assert!(!expected.is_empty());
    assert!(
        !owner_only.is_empty(),
        "the fixture roles must actually differ or this test cannot prove isolation"
    );

    run_backfill_and_cutover(&pool).await;

    let mut connection = pool.acquire().await.unwrap();
    let resolved = effective_permissions(&mut connection, "tnt_parity", "usr_parity_member")
        .await
        .unwrap();
    assert_eq!(
        resolved, expected,
        "Group-derived authority must migrate to exactly the legacy Group role's permission set"
    );
    for permission in &owner_only {
        assert!(
            !resolved.contains(permission),
            "the Group member must not inherit the owner's direct-assignment permission `{permission}`"
        );
    }
}

/// A Workspace User with no legacy role or Group role must resolve to no authority at all —
/// migration must not manufacture permissions from nothing.
#[sqlx::test(migrations = false)]
async fn a_workspace_user_with_no_legacy_authority_resolves_to_none(pool: PgPool) {
    apply_through_migration_control(&pool).await;
    seed_legacy_authority(&pool).await;
    run_backfill_and_cutover(&pool).await;

    let mut connection = pool.acquire().await.unwrap();
    let resolved = effective_permissions(&mut connection, "tnt_parity", "usr_parity_bystander")
        .await
        .unwrap();
    assert!(
        resolved.is_empty(),
        "a User with no legacy role or Group role must not resolve to any permission"
    );
}

/// A clean install — no legacy data ever existed — reaches `cleaned` with the legacy schema
/// entirely absent (12.8). Every other test in this crate exercises this same "apply every
/// migration from empty" path incidentally; this is the one that asserts on the destination state
/// directly rather than assuming it.
#[sqlx::test(migrations = "./migrations")]
async fn a_clean_install_reaches_cleaned_with_no_legacy_schema(pool: PgPool) {
    let phase: String = sqlx::query_scalar("SELECT phase FROM identity_plane_migration_gate")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(phase, "cleaned");

    let legacy_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables
         WHERE table_schema='public' AND table_name = ANY($1)
         ORDER BY table_name",
    )
    .bind(
        &[
            "accounts",
            "customer_workspaces",
            "workspace_users",
            "workspace_groups",
            "management_roles",
            "realm_user_subjects",
            "client_user_assignments",
            "unified_audit_events",
        ][..],
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        legacy_tables.is_empty(),
        "a clean install must never create legacy tables it will only have to drop: {legacy_tables:?}"
    );

    // Retained evidence tables exist even though nothing has been written to them yet.
    for table in [
        "identity_plane_provenance",
        "identity_plane_parity_reports",
        "audit_event_identity_migration_provenance",
    ] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_name=$1)",
        )
        .bind(table)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(exists, "{table} must survive a clean install");
    }
}

/// The other half of 12.8: a database that was never empty. Legacy Tenant, Group, and role data
/// seeded before any of this change's migrations run must upgrade through every phase - expand,
/// backfill, cutover, cleanup - and land correctly in the new plane, with the legacy schema gone
/// and this change's own historical evidence intact.
#[sqlx::test(migrations = false)]
async fn a_populated_legacy_database_upgrades_through_every_phase_to_cleaned(pool: PgPool) {
    apply_through_migration_control(&pool).await;
    seed_legacy_authority(&pool).await;
    run_backfill_and_cutover(&pool).await;
    run_cleanup(&pool).await;

    let phase: String = sqlx::query_scalar("SELECT phase FROM identity_plane_migration_gate")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(phase, "cleaned");

    // The migrated Tenant, User, and Group survived cleanup under their deterministic ids.
    let (tenant, owner, member): (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT
                (SELECT id FROM tenants WHERE id='tnt_parity'),
                (SELECT id FROM users WHERE id='usr_parity_owner'),
                (SELECT id FROM users WHERE id='usr_parity_member')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tenant.as_deref(), Some("tnt_parity"));
    assert_eq!(owner.as_deref(), Some("usr_parity_owner"));
    assert_eq!(member.as_deref(), Some("usr_parity_member"));

    // Authority parity survives the trip through cleanup, not just cutover.
    let mut connection = pool.acquire().await.unwrap();
    let resolved = effective_permissions(&mut connection, "tnt_parity", "usr_parity_owner")
        .await
        .unwrap();
    assert!(
        resolved.contains("group:write"),
        "the migrated owner's direct role authority must survive cleanup"
    );

    // The legacy schema this database once had is now gone.
    let legacy_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables
         WHERE table_schema='public'
           AND table_name = ANY($1)",
    )
    .bind(
        &[
            "accounts",
            "customer_workspaces",
            "workspace_users",
            "workspace_groups",
            "workspace_user_role_assignments",
            "workspace_group_role_assignments",
            "workspace_resource_sets",
            "management_roles",
        ][..],
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        legacy_tables.is_empty(),
        "cleanup must remove every legacy table even on a database that used them: {legacy_tables:?}"
    );

    // This change's own migration evidence survived the trip it documents.
    let provenance_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM identity_plane_provenance")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        provenance_rows > 0,
        "provenance from this database's own migration must be retained"
    );
    let parity_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_plane_parity_reports WHERE phase='cutover'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        parity_rows > 0,
        "the cutover parity report from this database's own migration must be retained"
    );
}
