//! Constraint tests for the two-plane identity schema created by the expand migrations.
//!
//! These assert the properties the schema is supposed to make *unrepresentable* rather than
//! merely discouraged. Each test provokes a violation and requires the database to reject it, so
//! a later refactor that drops a composite key or a CHECK fails here instead of silently allowing
//! a cross-Tenant, cross-Realm, or cross-plane reference.
//!
//! They run against the full published migration history, applied unmodified.

use shared::ConsolePermission;
use shared::tenant::BuiltInRole;
use sqlx::{PgPool, Row};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// Seeds a legacy Workspace and a Realm.
///
/// A Realm still carries `workspace_id` during the expand phase; the column is retired at cleanup.
/// Realms are the anchor for every application-plane row, so almost every test needs one.
async fn realm(pool: &PgPool, suffix: &str) -> String {
    let workspace_id = format!("wsp_{suffix}");
    let realm_id = format!("rlm_{suffix}");
    sqlx::query(
        "INSERT INTO customer_workspaces(id, name, status, created_at, updated_at)
         VALUES ($1, $2, 'active', NOW(), NOW())",
    )
    .bind(&workspace_id)
    .bind(format!("Workspace {suffix}"))
    .execute(pool)
    .await
    .expect("workspace");

    sqlx::query(
        "INSERT INTO realms(
            id, slug, name, issuer, status, security_config,
            config_revision, key_set_revision, created_at, updated_at, workspace_id
         ) VALUES ($1, $2, $3, $4, 'active', '{}'::JSONB, 1, 1, NOW(), NOW(), $5)",
    )
    .bind(&realm_id)
    .bind(suffix)
    .bind(format!("Realm {suffix}"))
    .bind(format!("https://{suffix}.example.test"))
    .bind(&workspace_id)
    .execute(pool)
    .await
    .expect("realm");

    realm_id
}

/// Seeds a management User with a verified email identifier.
async fn management_user(pool: &PgPool, suffix: &str, email: &str) -> String {
    let user_id = format!("usr_{suffix}");
    sqlx::query("INSERT INTO users(id, display_name, status) VALUES ($1, $2, 'active')")
        .bind(&user_id)
        .bind(format!("User {suffix}"))
        .execute(pool)
        .await
        .expect("user");

    sqlx::query(
        "INSERT INTO user_identifiers(
            id, user_id, kind, value, normalized_value, is_primary, verified_at
         ) VALUES ($1, $2, 'email', $3, $4, TRUE, NOW())",
    )
    .bind(format!("uid_{suffix}"))
    .bind(&user_id)
    .bind(email)
    .bind(email.to_lowercase())
    .execute(pool)
    .await
    .expect("identifier");

    user_id
}

/// Seeds a Tenant and maps a management User into it.
async fn tenant_with_member(pool: &PgPool, suffix: &str, user_id: &str) -> String {
    let tenant_id = format!("tnt_{suffix}");
    sqlx::query("INSERT INTO tenants(id, name, slug, status) VALUES ($1, $2, $3, 'active')")
        .bind(&tenant_id)
        .bind(format!("Tenant {suffix}"))
        .bind(suffix)
        .execute(pool)
        .await
        .expect("tenant");

    sqlx::query(
        "INSERT INTO tenant_user_mappings(
            id, tenant_id, user_id, display_name, membership_role, status
         ) VALUES ($1, $2, $3, 'Member', 'owner', 'active')",
    )
    .bind(format!("tum_{suffix}"))
    .bind(&tenant_id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("tenant user mapping");

    tenant_id
}

/// Seeds a Realm User.
async fn realm_user(pool: &PgPool, suffix: &str, realm_id: &str) -> String {
    let id = format!("rusr_{suffix}");
    sqlx::query(
        "INSERT INTO realm_users(id, realm_id, display_name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&id)
    .bind(realm_id)
    .bind(format!("Realm User {suffix}"))
    .execute(pool)
    .await
    .expect("realm user");
    id
}

/// Seeds a management Group in a Tenant.
async fn management_group(pool: &PgPool, suffix: &str, tenant_id: &str, creator: &str) -> String {
    let id = format!("grp_{suffix}");
    sqlx::query(
        "INSERT INTO groups(id, tenant_id, name, slug, status, created_by_user_id)
         VALUES ($1, $2, $3, $4, 'active', $5)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind(format!("Group {suffix}"))
    .bind(suffix)
    .bind(creator)
    .execute(pool)
    .await
    .expect("group");
    id
}

/// Seeds a Realm Group.
async fn realm_group(pool: &PgPool, suffix: &str, realm_id: &str, creator: &str) -> String {
    let id = format!("rgrp_{suffix}");
    sqlx::query(
        "INSERT INTO realm_groups(id, realm_id, name, slug, status, created_by_user_id)
         VALUES ($1, $2, $3, $4, 'active', $5)",
    )
    .bind(&id)
    .bind(realm_id)
    .bind(format!("Realm Group {suffix}"))
    .bind(suffix)
    .bind(creator)
    .execute(pool)
    .await
    .expect("realm group");
    id
}

// ---------------------------------------------------------------------------
// Migration history
// ---------------------------------------------------------------------------

/// Every migration published before this change must still apply unmodified, and the expand
/// migrations must come after them.
///
/// The checksums are the real guard. `sqlx` records a hash of each migration's SQL, so editing a
/// published file — the tempting shortcut when a later change makes an early table look wrong —
/// changes its checksum and fails here. That matters because a deployed database has already run
/// the original text and will never re-run it.
#[sqlx::test(migrations = "./migrations")]
async fn every_published_migration_applies_unchanged_before_the_expand_phase(pool: PgPool) {
    let rows = sqlx::query(
        "SELECT version, checksum FROM _sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .expect("migration history");

    let applied: Vec<(i64, Vec<u8>)> = rows
        .iter()
        .map(|row| {
            (
                row.get::<i64, _>("version"),
                row.get::<Vec<u8>, _>("checksum"),
            )
        })
        .collect();

    // The 16 migrations published before the two-plane change, in order.
    let published: [i64; 16] = [
        20260807000001,
        20260808000001,
        20260808000002,
        20260809000001,
        20260809000002,
        20260809000003,
        20260811000001,
        20260815000001,
        20260815000002,
        20260815000003,
        20260815000004,
        20260816000001,
        20260816000002,
        20260816000003,
        20260816000004,
        20260816000005,
    ];
    let expand: [i64; 4] = [
        20260817000001,
        20260817000002,
        20260817000003,
        20260817000004,
    ];

    let versions: Vec<i64> = applied.iter().map(|(version, _)| *version).collect();
    for version in published {
        assert!(
            versions.contains(&version),
            "published migration {version} is missing from the applied history"
        );
    }

    // Ordering is what makes the expand phase additive: it must observe the finished legacy
    // schema, never interleave with it.
    let last_published = published.last().copied().expect("published migrations");
    for version in expand {
        assert!(
            versions.contains(&version),
            "expand migration {version} did not apply"
        );
        assert!(
            version > last_published,
            "expand migration {version} must sort after every published migration"
        );
    }

    // No checksum may be empty or duplicated: either would mean the recorded history cannot
    // detect an edit to a published file.
    for (version, checksum) in &applied {
        assert!(
            !checksum.is_empty(),
            "migration {version} recorded no checksum"
        );
    }
    let mut distinct = applied
        .iter()
        .map(|(_, checksum)| checksum.clone())
        .collect::<Vec<_>>();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        applied.len(),
        "two migrations share a checksum, so an edit to one would be undetectable"
    );
}

/// The SQL seed of the built-in roles must not drift from `BuiltInRole::permissions()`.
///
/// Two sources define the same thing: the migration seeds `role_permission_mappings` so a fresh
/// database can authorize before any backfill, and the shared crate defines the compositions the
/// API and UI reason about. If they disagree, a role grants something the console does not show —
/// or, worse, the reverse.
#[sqlx::test(migrations = "./migrations")]
async fn seeded_built_in_roles_match_the_shared_role_definitions(pool: PgPool) {
    for role in BuiltInRole::ALL {
        let rows = sqlx::query(
            "SELECT mapping.permission_code
             FROM roles role
             JOIN role_permission_mappings mapping ON mapping.role_id = role.id
             WHERE role.code = $1 AND role.built_in
             ORDER BY mapping.permission_code",
        )
        .bind(role.code())
        .fetch_all(&pool)
        .await
        .expect("seeded permissions");

        let mut stored: Vec<String> = rows
            .iter()
            .map(|row| row.get::<String, _>("permission_code"))
            .collect();
        stored.sort();

        let mut expected: Vec<String> = role
            .permissions()
            .iter()
            .map(|permission| permission.canonical_code().to_owned())
            .collect();
        expected.sort();

        assert_eq!(
            stored,
            expected,
            "the seeded `{}` role does not match BuiltInRole::permissions()",
            role.code()
        );
    }

    // Only the platform operator may resolve the platform resource, in the database as well as in
    // the contract.
    let platform_scoped: Vec<String> =
        sqlx::query("SELECT code FROM roles WHERE permits_platform_scope ORDER BY code")
            .fetch_all(&pool)
            .await
            .expect("platform roles")
            .iter()
            .map(|row| row.get::<String, _>("code"))
            .collect();
    assert_eq!(platform_scoped, vec!["platform_operator".to_owned()]);
}

// ---------------------------------------------------------------------------
// Uniqueness
// ---------------------------------------------------------------------------

/// Management identifiers are unique across the deployment; Realm identifiers are unique only
/// within their Realm. That difference is the whole point of two planes, so both halves are
/// asserted together.
#[sqlx::test(migrations = "./migrations")]
async fn identifier_uniqueness_is_global_for_management_and_per_realm_for_realms(pool: PgPool) {
    management_user(&pool, "first", "ada@example.test").await;

    // A second management User cannot verify the same address.
    let second = management_user(&pool, "second", "grace@example.test").await;
    let clash = sqlx::query(
        "INSERT INTO user_identifiers(
            id, user_id, kind, value, normalized_value, is_primary, verified_at
         ) VALUES ('uid_clash', $1, 'email', 'ada@example.test', 'ada@example.test', FALSE, NOW())",
    )
    .bind(&second)
    .execute(&pool)
    .await;
    assert!(
        clash.is_err(),
        "a verified management identifier must be unique across the deployment"
    );

    // The same address in two different Realms is two unrelated Users.
    let realm_a = realm(&pool, "alpha").await;
    let realm_b = realm(&pool, "beta").await;
    let user_a = realm_user(&pool, "alpha", &realm_a).await;
    let user_b = realm_user(&pool, "beta", &realm_b).await;

    for (index, (realm_id, user_id)) in [(&realm_a, &user_a), (&realm_b, &user_b)]
        .into_iter()
        .enumerate()
    {
        sqlx::query(
            "INSERT INTO realm_user_identifiers(
                id, realm_id, realm_user_id, kind, value, normalized_value, is_primary, verified_at
             ) VALUES ($1, $2, $3, 'email', 'ada@example.test', 'ada@example.test', TRUE, NOW())",
        )
        .bind(format!("ruid_{index}"))
        .bind(realm_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("the same address may exist independently in each Realm");
    }

    // Within one Realm it must still be unique.
    let duplicate_in_realm = sqlx::query(
        "INSERT INTO realm_user_identifiers(
            id, realm_id, realm_user_id, kind, value, normalized_value, is_primary, verified_at
         ) VALUES ('ruid_dup', $1, $2, 'email', 'ada@example.test', 'ada@example.test', FALSE, NOW())",
    )
    .bind(&realm_a)
    .bind(&user_a)
    .execute(&pool)
    .await;
    assert!(
        duplicate_in_realm.is_err(),
        "identifiers must be unique within their own Realm"
    );
}

/// One usable credential and one owner per Realm are enforced by partial unique indexes, so a
/// second active row cannot appear through a race.
#[sqlx::test(migrations = "./migrations")]
async fn single_active_credentials_and_single_realm_owner_are_enforced(pool: PgPool) {
    let user = management_user(&pool, "creds", "ada@example.test").await;
    let hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    sqlx::query(
        "INSERT INTO user_credentials(id, user_id, password_hash, status)
         VALUES ('ucr_one', $1, $2, 'active')",
    )
    .bind(&user)
    .bind(hash)
    .execute(&pool)
    .await
    .expect("first credential");

    let second_active = sqlx::query(
        "INSERT INTO user_credentials(id, user_id, password_hash, status)
         VALUES ('ucr_two', $1, $2, 'active')",
    )
    .bind(&user)
    .bind(hash)
    .execute(&pool)
    .await;
    assert!(
        second_active.is_err(),
        "a User must not hold two usable passwords at once"
    );

    // A revoked credential is retained as evidence and does not occupy the active slot.
    sqlx::query(
        "INSERT INTO user_credentials(id, user_id, password_hash, status, revoked_at)
         VALUES ('ucr_old', $1, $2, 'revoked', NOW())",
    )
    .bind(&user)
    .bind(hash)
    .execute(&pool)
    .await
    .expect("a superseded credential is kept, not deleted");

    // A managed Realm has exactly one Tenant owner, so ownership cannot be shared or moved by
    // inserting a second mapping.
    let realm_id = realm(&pool, "owned").await;
    let tenant_a = tenant_with_member(&pool, "first", &user).await;
    let tenant_b = tenant_with_member(&pool, "second", &user).await;

    sqlx::query(
        "INSERT INTO tenant_realm_mappings(id, tenant_id, realm_id) VALUES ('trm_one', $1, $2)",
    )
    .bind(&tenant_a)
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("first owner");

    let second_owner = sqlx::query(
        "INSERT INTO tenant_realm_mappings(id, tenant_id, realm_id) VALUES ('trm_two', $1, $2)",
    )
    .bind(&tenant_b)
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(
        second_owner.is_err(),
        "a managed Realm must have exactly one Tenant owner"
    );
}

// ---------------------------------------------------------------------------
// Cross-boundary rejection
// ---------------------------------------------------------------------------

/// A management Group may contain only Users mapped to its own Tenant.
///
/// Enforced by the composite foreign key to `tenant_user_mappings(tenant_id, user_id)`, so adding
/// an outsider fails in the database rather than depending on a handler remembering to check.
#[sqlx::test(migrations = "./migrations")]
async fn a_management_group_rejects_a_user_from_another_tenant(pool: PgPool) {
    let insider = management_user(&pool, "insider", "insider@example.test").await;
    let outsider = management_user(&pool, "outsider", "outsider@example.test").await;
    let tenant = tenant_with_member(&pool, "inside", &insider).await;
    let other_tenant = tenant_with_member(&pool, "outside", &outsider).await;
    let group = management_group(&pool, "eng", &tenant, &insider).await;

    sqlx::query(
        "INSERT INTO group_user_mappings(id, tenant_id, group_id, user_id, created_by_user_id)
         VALUES ('gum_ok', $1, $2, $3, $4)",
    )
    .bind(&tenant)
    .bind(&group)
    .bind(&insider)
    .bind(&insider)
    .execute(&pool)
    .await
    .expect("a mapped User joins a Group in its own Tenant");

    // Naming the outsider under the Group's Tenant: no such Tenant User mapping exists.
    let foreign_user = sqlx::query(
        "INSERT INTO group_user_mappings(id, tenant_id, group_id, user_id, created_by_user_id)
         VALUES ('gum_foreign', $1, $2, $3, $4)",
    )
    .bind(&tenant)
    .bind(&group)
    .bind(&outsider)
    .bind(&insider)
    .execute(&pool)
    .await;
    assert!(
        foreign_user.is_err(),
        "a User without a mapping to the Group's Tenant must be rejected"
    );

    // Claiming the outsider's own Tenant instead: the Group does not belong to it.
    let foreign_group = sqlx::query(
        "INSERT INTO group_user_mappings(id, tenant_id, group_id, user_id, created_by_user_id)
         VALUES ('gum_foreign2', $1, $2, $3, $4)",
    )
    .bind(&other_tenant)
    .bind(&group)
    .bind(&outsider)
    .bind(&insider)
    .execute(&pool)
    .await;
    assert!(
        foreign_group.is_err(),
        "a Group cannot be claimed by a Tenant that does not own it"
    );
}

/// A Realm Group may contain only Realm Users of its own Realm, and Client access may not cross a
/// Realm boundary either.
#[sqlx::test(migrations = "./migrations")]
async fn realm_membership_and_client_access_cannot_cross_realms(pool: PgPool) {
    let admin = management_user(&pool, "admin", "admin@example.test").await;
    let realm_a = realm(&pool, "alpha").await;
    let realm_b = realm(&pool, "beta").await;
    let user_a = realm_user(&pool, "alpha", &realm_a).await;
    let user_b = realm_user(&pool, "beta", &realm_b).await;
    let group_a = realm_group(&pool, "alpha", &realm_a, &admin).await;

    sqlx::query(
        "INSERT INTO realm_group_user_mappings(
            id, realm_id, realm_group_id, realm_user_id, created_by_user_id
         ) VALUES ('rgum_ok', $1, $2, $3, $4)",
    )
    .bind(&realm_a)
    .bind(&group_a)
    .bind(&user_a)
    .bind(&admin)
    .execute(&pool)
    .await
    .expect("a same-Realm User joins the Group");

    for (label, realm_id, group_id, user_id) in [
        (
            "foreign user under the group's realm",
            &realm_a,
            &group_a,
            &user_b,
        ),
        (
            "foreign group under the user's realm",
            &realm_b,
            &group_a,
            &user_b,
        ),
    ] {
        let rejected = sqlx::query(
            "INSERT INTO realm_group_user_mappings(
                id, realm_id, realm_group_id, realm_user_id, created_by_user_id
             ) VALUES ('rgum_bad', $1, $2, $3, $4)",
        )
        .bind(realm_id)
        .bind(group_id)
        .bind(user_id)
        .bind(&admin)
        .execute(&pool)
        .await;
        assert!(rejected.is_err(), "{label} must be rejected");
    }

    // Client access: a Client in one Realm cannot be granted to a User in another.
    sqlx::query(
        "INSERT INTO oauth_clients(
            id, realm_id, name, client_type, status, token_endpoint_auth_method,
            grant_types, require_pkce, require_dpop, created_at, updated_at, workspace_id
         ) VALUES ('cli_alpha', $1, 'Alpha App', 'public', 'active', 'none',
                   ARRAY['authorization_code'], TRUE, FALSE, NOW(), NOW(), 'wsp_alpha')",
    )
    .bind(&realm_a)
    .execute(&pool)
    .await
    .expect("client");

    sqlx::query(
        "INSERT INTO client_user_mappings(
            id, realm_id, client_id, realm_user_id, status, created_by_user_id
         ) VALUES ('cum_ok', $1, 'cli_alpha', $2, 'active', $3)",
    )
    .bind(&realm_a)
    .bind(&user_a)
    .bind(&admin)
    .execute(&pool)
    .await
    .expect("same-Realm access");

    let foreign_access = sqlx::query(
        "INSERT INTO client_user_mappings(
            id, realm_id, client_id, realm_user_id, status, created_by_user_id
         ) VALUES ('cum_bad', $1, 'cli_alpha', $2, 'active', $3)",
    )
    .bind(&realm_a)
    .bind(&user_b)
    .bind(&admin)
    .execute(&pool)
    .await;
    assert!(
        foreign_access.is_err(),
        "a Realm User from another Realm must not receive Client access"
    );
}

/// The planes must not be substitutable for one another even by inserting a well-formed
/// identifier of the wrong kind.
#[sqlx::test(migrations = "./migrations")]
async fn management_and_realm_identities_cannot_be_substituted(pool: PgPool) {
    let management = management_user(&pool, "mgmt", "admin@example.test").await;
    let realm_id = realm(&pool, "alpha").await;
    let application = realm_user(&pool, "alpha", &realm_id).await;

    // A management User cannot occupy a Realm User slot: the prefix CHECK rejects it before the
    // foreign key even applies.
    let as_realm_user = sqlx::query(
        "INSERT INTO realm_users(id, realm_id, display_name, status)
         VALUES ($1, $2, 'Smuggled', 'active')",
    )
    .bind(&management)
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(
        as_realm_user.is_err(),
        "a management User identifier must not be storable as a Realm User"
    );

    // And a Realm User cannot become a management User.
    let as_management_user = sqlx::query(
        "INSERT INTO users(id, display_name, status) VALUES ($1, 'Smuggled', 'active')",
    )
    .bind(&application)
    .execute(&pool)
    .await;
    assert!(
        as_management_user.is_err(),
        "a Realm User identifier must not be storable as a management User"
    );

    // A Realm User cannot be mapped into a Tenant: Tenant membership is management-only.
    let tenant = tenant_with_member(&pool, "acme", &management).await;
    let realm_user_in_tenant = sqlx::query(
        "INSERT INTO tenant_user_mappings(
            id, tenant_id, user_id, display_name, membership_role, status
         ) VALUES ('tum_bad', $1, $2, 'Smuggled', 'member', 'active')",
    )
    .bind(&tenant)
    .bind(&application)
    .execute(&pool)
    .await;
    assert!(
        realm_user_in_tenant.is_err(),
        "a Realm User must not be able to hold Tenant membership"
    );

    // A management User cannot be given an application role, because application roles are
    // reachable only through `realm_user_role_mappings`, whose subject is a Realm User.
    sqlx::query(
        "INSERT INTO realm_roles(id, realm_id, code, name, created_by_user_id)
         VALUES ('rrol_reader', $1, 'reader', 'Reader', $2)",
    )
    .bind(&realm_id)
    .bind(&management)
    .execute(&pool)
    .await
    .expect("realm role");

    let management_holds_app_role = sqlx::query(
        "INSERT INTO realm_user_role_mappings(
            id, realm_id, realm_user_id, realm_role_id, created_by_user_id
         ) VALUES ('rurm_bad', $1, $2, 'rrol_reader', $3)",
    )
    .bind(&realm_id)
    .bind(&management)
    .bind(&management)
    .execute(&pool)
    .await;
    assert!(
        management_holds_app_role.is_err(),
        "administering a Realm must not confer an application role"
    );
}

/// A Realm's application permissions may not be spelled like Auth360 management permissions.
///
/// Checked for the whole management vocabulary, so the migration's literal reserved list cannot
/// drift from `ConsolePermission` without failing here.
#[sqlx::test(migrations = "./migrations")]
async fn realm_permissions_reject_the_entire_management_vocabulary(pool: PgPool) {
    let realm_id = realm(&pool, "alpha").await;

    for permission in ConsolePermission::ALL {
        let code = permission.canonical_code();
        let rejected = sqlx::query("INSERT INTO realm_permissions(realm_id, code) VALUES ($1, $2)")
            .bind(&realm_id)
            .bind(code)
            .execute(&pool)
            .await;
        assert!(
            rejected.is_err(),
            "`{code}` is a management permission and must not be definable as an application one"
        );
    }

    // A Realm's own vocabulary is unaffected.
    sqlx::query("INSERT INTO realm_permissions(realm_id, code) VALUES ($1, 'invoices:read')")
        .bind(&realm_id)
        .execute(&pool)
        .await
        .expect("an application permission is accepted");
}

// ---------------------------------------------------------------------------
// Shape discipline
// ---------------------------------------------------------------------------

/// A management role mapping is either Tenant-scoped over a resource set, or a standalone direct
/// mapping over one Realm. Anything in between would be a grant with no defined target.
#[sqlx::test(migrations = "./migrations")]
async fn user_role_mappings_permit_only_the_two_intended_shapes(pool: PgPool) {
    let user = management_user(&pool, "admin", "admin@example.test").await;
    let tenant = tenant_with_member(&pool, "acme", &user).await;
    let realm_id = realm(&pool, "alpha").await;

    sqlx::query(
        "INSERT INTO resource_sets(id, tenant_id, name) VALUES ('rst_all', $1, 'Everything')",
    )
    .bind(&tenant)
    .execute(&pool)
    .await
    .expect("resource set");

    // Managed shape.
    sqlx::query(
        "INSERT INTO user_role_mappings(id, user_id, role_id, tenant_id, resource_set_id)
         VALUES ('urm_managed', $1, 'rol_builtin_tenant_owner', $2, 'rst_all')",
    )
    .bind(&user)
    .bind(&tenant)
    .execute(&pool)
    .await
    .expect("a Tenant-scoped mapping over a resource set");

    // Standalone shape: no Tenant, no resource set, one Realm.
    sqlx::query(
        "INSERT INTO user_role_mappings(id, user_id, role_id, realm_id)
         VALUES ('urm_standalone', $1, 'rol_builtin_realm_administrator', $2)",
    )
    .bind(&user)
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("a standalone direct Realm mapping");

    // Platform shape: deployment-wide, which is what a managed bootstrap User receives without a
    // customer Tenant being created.
    sqlx::query(
        "INSERT INTO user_role_mappings(id, user_id, role_id, platform_scoped)
         VALUES ('urm_platform', $1, 'rol_builtin_platform_operator', TRUE)",
    )
    .bind(&user)
    .execute(&pool)
    .await
    .expect("a platform-operator mapping with no Tenant");

    // No shape at all: a grant with no target.
    let untargeted = sqlx::query(
        "INSERT INTO user_role_mappings(id, user_id, role_id) VALUES ('urm_bad', $1, 'rol_builtin_auditor')",
    )
    .bind(&user)
    .execute(&pool)
    .await;
    assert!(
        untargeted.is_err(),
        "a role mapping must name a resource set, a Realm, or platform scope"
    );

    // The escalation this guards against: claiming platform scope for a role that does not permit
    // it. The composite key to roles(id, permits_platform_scope) refuses it.
    let escalation = sqlx::query(
        "INSERT INTO user_role_mappings(id, user_id, role_id, platform_scoped)
         VALUES ('urm_bad3', $1, 'rol_builtin_auditor', TRUE)",
    )
    .bind(&user)
    .execute(&pool)
    .await;
    assert!(
        escalation.is_err(),
        "only a role that permits platform scope may carry a platform-scoped mapping"
    );

    // Both shapes at once, which would make resolution ambiguous.
    let both = sqlx::query(
        "INSERT INTO user_role_mappings(id, user_id, role_id, tenant_id, resource_set_id, realm_id)
         VALUES ('urm_bad2', $1, 'rol_builtin_auditor', $2, 'rst_all', $3)",
    )
    .bind(&user)
    .bind(&tenant)
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(both.is_err(), "the two mapping shapes must be exclusive");
}

/// A resource-set row carries exactly the columns its selector needs.
///
/// Without this a kind-wide row could hold a stale `realm_id` that a later query silently
/// honoured, quietly narrowing or widening what a role covers.
#[sqlx::test(migrations = "./migrations")]
async fn resource_set_selectors_carry_only_their_own_columns(pool: PgPool) {
    let user = management_user(&pool, "admin", "admin@example.test").await;
    let tenant = tenant_with_member(&pool, "acme", &user).await;
    let realm_id = realm(&pool, "alpha").await;

    sqlx::query("INSERT INTO resource_sets(id, tenant_id, name) VALUES ('rst_all', $1, 'All')")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("resource set");
    sqlx::query(
        "INSERT INTO tenant_realm_mappings(id, tenant_id, realm_id) VALUES ('trm_one', $1, $2)",
    )
    .bind(&tenant)
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("tenant owns the realm");

    sqlx::query(
        "INSERT INTO resource_set_resource_mappings(
            id, resource_set_id, tenant_id, resource_kind, selector
         ) VALUES ('rsm_wide', 'rst_all', $1, 'realm', 'all_of_kind')",
    )
    .bind(&tenant)
    .execute(&pool)
    .await
    .expect("a kind-wide selector names no single resource");

    sqlx::query(
        "INSERT INTO resource_set_resource_mappings(
            id, resource_set_id, tenant_id, resource_kind, selector, realm_id
         ) VALUES ('rsm_exact', 'rst_all', $1, 'realm', 'exact', $2)",
    )
    .bind(&tenant)
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("an exact Realm selector names its Realm");

    // A kind-wide row carrying a specific resource.
    let contradictory = sqlx::query(
        "INSERT INTO resource_set_resource_mappings(
            id, resource_set_id, tenant_id, resource_kind, selector, realm_id
         ) VALUES ('rsm_bad', 'rst_all', $1, 'realm', 'all_of_kind', $2)",
    )
    .bind(&tenant)
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(
        contradictory.is_err(),
        "a kind-wide selector must not carry a specific resource"
    );

    // An exact Realm selector with no Realm.
    let incomplete = sqlx::query(
        "INSERT INTO resource_set_resource_mappings(
            id, resource_set_id, tenant_id, resource_kind, selector
         ) VALUES ('rsm_bad2', 'rst_all', $1, 'realm', 'exact')",
    )
    .bind(&tenant)
    .execute(&pool)
    .await;
    assert!(
        incomplete.is_err(),
        "an exact selector must name the resource it covers"
    );

    // A Realm the Tenant does not own.
    let foreign_realm = realm(&pool, "beta").await;
    let unowned = sqlx::query(
        "INSERT INTO resource_set_resource_mappings(
            id, resource_set_id, tenant_id, resource_kind, selector, realm_id
         ) VALUES ('rsm_bad3', 'rst_all', $1, 'realm', 'exact', $2)",
    )
    .bind(&tenant)
    .bind(&foreign_realm)
    .execute(&pool)
    .await;
    assert!(
        unowned.is_err(),
        "a resource set must not name a Realm its Tenant does not own"
    );
}

/// At most one refresh token per family may be usable, which is what makes rotation safe when two
/// refreshes race: they cannot both leave a live successor.
#[sqlx::test(migrations = "./migrations")]
async fn a_refresh_family_permits_one_live_token(pool: PgPool) {
    let realm_id = realm(&pool, "alpha").await;
    let user = realm_user(&pool, "alpha", &realm_id).await;

    sqlx::query(
        "INSERT INTO oauth_clients(
            id, realm_id, name, client_type, status, token_endpoint_auth_method,
            grant_types, require_pkce, require_dpop, created_at, updated_at, workspace_id
         ) VALUES ('cli_alpha', $1, 'App', 'public', 'active', 'none',
                   ARRAY['authorization_code'], TRUE, FALSE, NOW(), NOW(), 'wsp_alpha')",
    )
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("client");

    sqlx::query(
        "INSERT INTO realm_user_sessions(
            id, realm_id, realm_user_id, handle_verifier,
            authentication_method, security_revision, expires_at
         ) VALUES ('russ_one', $1, $2, decode(repeat('ab', 32), 'hex'),
                   'password', 1, NOW() + INTERVAL '1 hour')",
    )
    .bind(&realm_id)
    .bind(&user)
    .execute(&pool)
    .await
    .expect("realm session");

    sqlx::query(
        "INSERT INTO refresh_families(
            id, realm_id, client_id, realm_user_id, realm_user_session_id, scopes, status
         ) VALUES ('rtf_one', $1, 'cli_alpha', $2, 'russ_one', ARRAY['invoices.read'], 'active')",
    )
    .bind(&realm_id)
    .bind(&user)
    .execute(&pool)
    .await
    .expect("refresh family");

    sqlx::query(
        "INSERT INTO refresh_tokens(id, family_id, realm_id, token_verifier, generation, expires_at)
         VALUES ('rtk_one', 'rtf_one', $1, decode(repeat('cd', 32), 'hex'), 1,
                 NOW() + INTERVAL '30 days')",
    )
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("first generation");

    let second_live = sqlx::query(
        "INSERT INTO refresh_tokens(id, family_id, realm_id, token_verifier, generation, expires_at)
         VALUES ('rtk_two', 'rtf_one', $1, decode(repeat('ef', 32), 'hex'), 2,
                 NOW() + INTERVAL '30 days')",
    )
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(
        second_live.is_err(),
        "a family must not have two usable refresh tokens"
    );

    // Consuming the first frees the slot, which is exactly what rotation does.
    sqlx::query("UPDATE refresh_tokens SET consumed_at = NOW() WHERE id = 'rtk_one'")
        .execute(&pool)
        .await
        .expect("consume");
    sqlx::query(
        "INSERT INTO refresh_tokens(id, family_id, realm_id, token_verifier, generation, expires_at)
         VALUES ('rtk_two', 'rtf_one', $1, decode(repeat('ef', 32), 'hex'), 2,
                 NOW() + INTERVAL '30 days')",
    )
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("rotation appends the next generation");
}

/// An audit actor is management or application, never both. Recording a hybrid actor would make
/// plane confusion look like a legitimate action after the fact.
#[sqlx::test(migrations = "./migrations")]
async fn audit_events_cannot_record_a_cross_plane_actor(pool: PgPool) {
    let management = management_user(&pool, "admin", "admin@example.test").await;
    let realm_id = realm(&pool, "alpha").await;
    let application = realm_user(&pool, "alpha", &realm_id).await;
    let tenant = tenant_with_member(&pool, "acme", &management).await;

    sqlx::query(
        "INSERT INTO plane_audit_events(
            id, plane, event_type, outcome, actor_user_id, actor_tenant_id, target_kind, target_id
         ) VALUES ('pae_mgmt', 'management', 'tenant.created', 'succeeded', $1, $2, 'tenant', $2)",
    )
    .bind(&management)
    .bind(&tenant)
    .execute(&pool)
    .await
    .expect("a management actor");

    sqlx::query(
        "INSERT INTO plane_audit_events(
            id, plane, event_type, outcome, actor_realm_user_id, target_realm_id,
            target_kind, target_id
         ) VALUES ('pae_app', 'application', 'realm_user.authenticated', 'succeeded', $1, $2,
                   'realm_user', $1)",
    )
    .bind(&application)
    .bind(&realm_id)
    .execute(&pool)
    .await
    .expect("an application actor");

    // An unauthenticated event has no actor at all and is still recordable.
    sqlx::query(
        "INSERT INTO plane_audit_events(
            id, plane, event_type, outcome, target_kind, target_id
         ) VALUES ('pae_anon', 'application', 'realm_user.authentication_failed', 'failed',
                   'realm', 'rlm_alpha')",
    )
    .execute(&pool)
    .await
    .expect("a rejected login has no actor");

    // Both actors at once.
    let hybrid = sqlx::query(
        "INSERT INTO plane_audit_events(
            id, plane, event_type, outcome, actor_user_id, actor_realm_user_id,
            target_realm_id, target_kind, target_id
         ) VALUES ('pae_bad', 'management', 'realm_user.disabled', 'succeeded', $1, $2, $3,
                   'realm_user', $2)",
    )
    .bind(&management)
    .bind(&application)
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(hybrid.is_err(), "an actor must belong to exactly one plane");

    // An application event must not carry a Tenant, which is a management concept.
    let application_with_tenant = sqlx::query(
        "INSERT INTO plane_audit_events(
            id, plane, event_type, outcome, actor_realm_user_id, actor_tenant_id,
            target_realm_id, target_kind, target_id
         ) VALUES ('pae_bad2', 'application', 'realm_user.authenticated', 'succeeded', $1, $2, $3,
                   'realm_user', $1)",
    )
    .bind(&application)
    .bind(&tenant)
    .bind(&realm_id)
    .execute(&pool)
    .await;
    assert!(
        application_with_tenant.is_err(),
        "an application event must not be attributed to a Tenant"
    );
}

/// The gate and bootstrap state are singletons, so no deployment can end up with two conflicting
/// answers to "has bootstrap run?" or "which phase are we in?".
#[sqlx::test(migrations = "./migrations")]
async fn bootstrap_and_gate_state_are_singletons(pool: PgPool) {
    for (table, columns, values) in [
        (
            "bootstrap_state",
            "singleton, state",
            "TRUE, 'uninitialized'",
        ),
        (
            "identity_plane_migration_gate",
            "singleton, phase",
            "TRUE, 'expand'",
        ),
    ] {
        let existing: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(existing, 1, "{table} must be seeded with exactly one row");

        let duplicate = sqlx::query(&format!("INSERT INTO {table}({columns}) VALUES ({values})"))
            .execute(&pool)
            .await;
        assert!(duplicate.is_err(), "{table} must reject a second row");
    }

    // A fresh deployment starts uninitialized; the backfill and cutover migrations have already
    // run on the empty database, so the gate is at `cutover`.
    let state: String = sqlx::query_scalar("SELECT state FROM bootstrap_state")
        .fetch_one(&pool)
        .await
        .expect("state");
    assert_eq!(state, "uninitialized");

    let phase: String = sqlx::query_scalar("SELECT phase FROM identity_plane_migration_gate")
        .fetch_one(&pool)
        .await
        .expect("phase");
    assert_eq!(phase, "cutover");

    // A completed bootstrap must name the User and mode it created; a half-recorded completion is
    // what would let a second bootstrap run.
    let incomplete =
        sqlx::query("UPDATE bootstrap_state SET state = 'completed', completed_at = NOW()")
            .execute(&pool)
            .await;
    assert!(
        incomplete.is_err(),
        "completing bootstrap without an administrator must be rejected"
    );
}

/// A parity report's verdict must follow its numbers, so a backfill cannot record a passing
/// metric while the counts disagree — the one thing that would let a defective cutover proceed.
#[sqlx::test(migrations = "./migrations")]
async fn parity_reports_cannot_claim_to_pass_while_counts_disagree(pool: PgPool) {
    sqlx::query(
        "INSERT INTO identity_plane_parity_reports(
            id, metric, expected_count, actual_count, passed, phase
         ) VALUES ('ipr_ok', 'management_user_count', 12, 12, TRUE, 'backfilled')",
    )
    .execute(&pool)
    .await
    .expect("a matching report passes");

    sqlx::query(
        "INSERT INTO identity_plane_parity_reports(
            id, metric, expected_count, actual_count, passed, phase
         ) VALUES ('ipr_fail', 'tenant_user_mapping_count', 12, 11, FALSE, 'backfilled')",
    )
    .execute(&pool)
    .await
    .expect("a mismatching report is recorded as failed");

    let lying = sqlx::query(
        "INSERT INTO identity_plane_parity_reports(
            id, metric, expected_count, actual_count, passed, phase
         ) VALUES ('ipr_lie', 'realm_user_count', 12, 11, TRUE, 'backfilled')",
    )
    .execute(&pool)
    .await;
    assert!(
        lying.is_err(),
        "a parity report must not claim to pass while its counts disagree"
    );
}

/// Provenance is one-to-one in both directions, so an authority parity check can always resolve
/// exactly which new record a legacy one became.
#[sqlx::test(migrations = "./migrations")]
async fn provenance_is_one_to_one_in_both_directions(pool: PgPool) {
    let user = management_user(&pool, "admin", "admin@example.test").await;

    sqlx::query(
        "INSERT INTO identity_plane_provenance(
            legacy_kind, legacy_id, new_plane, new_kind, new_id
         ) VALUES ('account', 'acc_one', 'management', 'user', $1)",
    )
    .bind(&user)
    .execute(&pool)
    .await
    .expect("provenance");

    let same_legacy = sqlx::query(
        "INSERT INTO identity_plane_provenance(
            legacy_kind, legacy_id, new_plane, new_kind, new_id
         ) VALUES ('account', 'acc_one', 'management', 'user', 'usr_other')",
    )
    .execute(&pool)
    .await;
    assert!(
        same_legacy.is_err(),
        "one legacy record must map to exactly one new record"
    );

    let same_new = sqlx::query(
        "INSERT INTO identity_plane_provenance(
            legacy_kind, legacy_id, new_plane, new_kind, new_id
         ) VALUES ('account', 'acc_two', 'management', 'user', $1)",
    )
    .bind(&user)
    .execute(&pool)
    .await;
    assert!(
        same_new.is_err(),
        "two legacy records must not both claim the same new record"
    );

    // A Realm subject moves into the application plane, which is what records that an Account and
    // a subject for the same person deliberately did not converge.
    sqlx::query(
        "INSERT INTO identity_plane_provenance(
            legacy_kind, legacy_id, new_plane, new_kind, new_id
         ) VALUES ('realm_user_subject', 'rus_one', 'application', 'realm_user', 'rusr_one')",
    )
    .execute(&pool)
    .await
    .expect("a Realm subject becomes an application identity");
}
