//! One-time management administrator provisioning.
//!
//! The singleton row is locked inside the transaction before any User row is inserted.  That is
//! deliberately stronger than relying on a process-local once cell: two replicas pointed at a
//! fresh PostgreSQL database serialize on the same row, and a restart cannot reset the stored
//! credential even when its original environment variables remain mounted.

use sqlx::PgPool;

use crate::{
    auth_mechanics::identifier::NormalizedIdentifier,
    config::{DeploymentMode, SecurityConfig},
    domain::new_id,
    error::KernelError,
};

const BOOTSTRAP_DISPLAY_NAME: &str = "Bootstrap Administrator";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BootstrapStatus {
    Pending,
    Completed,
    Created,
}

/// Consumes configured bootstrap credentials exactly once.
///
/// A completed deployment returns without inspecting or changing the configured secret values.
/// An uninitialized deployment without credentials stays pending; readiness closes that deployment
/// in task 9.10 while retaining a safe way to provide secrets on a later restart.
pub(crate) async fn ensure(
    pool: &PgPool,
    config: &SecurityConfig,
) -> Result<BootstrapStatus, KernelError> {
    let mut transaction = pool.begin().await?;
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM bootstrap_state WHERE singleton=TRUE FOR UPDATE")
            .fetch_optional(&mut *transaction)
            .await?;
    let state =
        state.ok_or_else(|| KernelError::configuration("bootstrap state is unavailable"))?;

    if state == "completed" {
        transaction.commit().await?;
        return Ok(BootstrapStatus::Completed);
    }
    if state != "uninitialized" {
        return Err(KernelError::configuration("bootstrap state is invalid"));
    }
    let Some(credentials) = config.bootstrap_credentials.as_ref() else {
        transaction.commit().await?;
        return Ok(BootstrapStatus::Pending);
    };

    let identifier = NormalizedIdentifier::parse_email(credentials.identifier())?;
    let user_id = new_id("usr");
    sqlx::query("INSERT INTO users(id, display_name, status) VALUES($1, $2, 'active')")
        .bind(&user_id)
        .bind(BOOTSTRAP_DISPLAY_NAME)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO user_identifiers(
            id, user_id, kind, value, normalized_value, is_primary, verified_at
         ) VALUES($1, $2, 'email', $3, $4, TRUE, NOW())",
    )
    .bind(new_id("uid"))
    .bind(&user_id)
    .bind(identifier.display())
    .bind(identifier.normalized())
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO user_credentials(id, user_id, password_hash, status, rotation_required)
         VALUES($1, $2, $3, 'active', TRUE)",
    )
    .bind(new_id("ucr"))
    .bind(&user_id)
    .bind(credentials.password_verifier())
    .execute(&mut *transaction)
    .await?;
    match config.deployment_mode {
        DeploymentMode::Managed => {
            // Bootstrap must not manufacture a customer Tenant just to express deployment-wide
            // administration. The database's `(role_id, platform_scoped)` foreign key makes this
            // shape valid only for a role explicitly permitted to carry platform authority.
            sqlx::query(
                "INSERT INTO user_role_mappings(id, user_id, role_id, platform_scoped)
                 VALUES($1, $2, 'rol_builtin_platform_operator', TRUE)",
            )
            .bind(new_id("urm"))
            .bind(&user_id)
            .execute(&mut *transaction)
            .await?;
        }
        DeploymentMode::Standalone => {
            let slug = config.standalone_realm_slug.as_deref().ok_or_else(|| {
                KernelError::configuration("standalone bootstrap requires a configured Realm")
            })?;
            let realm_id: Option<String> = sqlx::query_scalar(
                "SELECT id FROM realms WHERE slug=$1 AND status='active' FOR KEY SHARE",
            )
            .bind(slug)
            .fetch_optional(&mut *transaction)
            .await?;
            let realm_id = realm_id.ok_or_else(|| {
                KernelError::configuration("standalone bootstrap Realm is unavailable")
            })?;
            // A standalone mapping has neither Tenant nor resource-set columns. The table CHECK
            // makes a later accidental Tenant association impossible rather than merely relying
            // on this startup code to remember the distinction.
            sqlx::query(
                "INSERT INTO user_role_mappings(id, user_id, role_id, platform_scoped, realm_id)
                 VALUES($1, $2, 'rol_builtin_realm_administrator', FALSE, $3)",
            )
            .bind(new_id("urm"))
            .bind(&user_id)
            .bind(realm_id)
            .execute(&mut *transaction)
            .await?;
        }
    }
    sqlx::query(
        "UPDATE bootstrap_state
         SET state='completed', deployment_mode=$1, bootstrap_user_id=$2, completed_at=NOW()
         WHERE singleton=TRUE AND state='uninitialized'",
    )
    .bind(config.deployment_mode.as_str())
    .bind(&user_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(BootstrapStatus::Created)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sqlx::PgPool;

    use crate::{
        AppState,
        config::{BootstrapCredentials, DeploymentMode, SecurityConfig},
        password,
    };

    use super::{BootstrapStatus, ensure};

    fn configured_bootstrap(verifier_password: &str) -> SecurityConfig {
        let mut config = SecurityConfig::for_tests("unused");
        let state = AppState::test_without_database();
        let verifier = password::hash(
            &state,
            verifier_password,
            config.account_credential_pepper.as_ref().unwrap(),
        )
        .unwrap();
        config.bootstrap_credentials = Some(BootstrapCredentials::for_tests(
            Arc::<str>::from("admin@example.test"),
            Arc::<str>::from(verifier),
        ));
        config
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn bootstrap_is_transactional_concurrent_and_never_resets_credentials(pool: PgPool) {
        let initial = configured_bootstrap("correct horse battery");
        let replacement = configured_bootstrap("a different bootstrap credential");
        let tenant_count_before: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants")
            .fetch_one(&pool)
            .await
            .unwrap();

        let (first, second) = tokio::join!(ensure(&pool, &initial), ensure(&pool, &initial));
        let statuses = [first.unwrap(), second.unwrap()];
        assert!(statuses.contains(&BootstrapStatus::Created));
        assert!(statuses.contains(&BootstrapStatus::Completed));

        let user_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(user_count, 1);
        let (user_id, verifier, rotation_required): (String, String, bool) = sqlx::query_as(
            "SELECT u.id, c.password_hash, c.rotation_required
             FROM users u JOIN user_credentials c ON c.user_id=u.id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(rotation_required);
        let platform_mapping: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_role_mappings
             WHERE user_id=$1 AND role_id='rol_builtin_platform_operator' AND platform_scoped",
        )
        .bind(&user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(platform_mapping, 1);
        let tenant_count_after: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            tenant_count_after, tenant_count_before,
            "managed bootstrap must not create a customer Tenant"
        );

        assert_eq!(
            ensure(&pool, &replacement).await.unwrap(),
            BootstrapStatus::Completed
        );
        let after: String = sqlx::query_scalar(
            "SELECT password_hash FROM user_credentials WHERE user_id=$1 AND status='active'",
        )
        .bind(&user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            after, verifier,
            "restart must not replace the bootstrap verifier"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn uninitialized_deployment_without_inputs_stays_pending(pool: PgPool) {
        assert_eq!(
            ensure(&pool, &SecurityConfig::for_tests("unused"))
                .await
                .unwrap(),
            BootstrapStatus::Pending
        );
        let state: String =
            sqlx::query_scalar("SELECT state FROM bootstrap_state WHERE singleton=TRUE")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, "uninitialized");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn standalone_bootstrap_receives_only_direct_realm_authority(pool: PgPool) {
        sqlx::query(
            "INSERT INTO realms(id, slug, name, issuer, security_config)
             VALUES('rlm_standalone', 'standalone', 'Standalone',
                    'https://idp.example.test/realms/standalone', '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut config = configured_bootstrap("correct horse battery");
        config.deployment_mode = DeploymentMode::Standalone;
        config.standalone_realm_slug = Some("standalone".into());

        assert_eq!(
            ensure(&pool, &config).await.unwrap(),
            BootstrapStatus::Created
        );
        let (role_id, platform_scoped, tenant_id, resource_set_id, realm_id): (
            String,
            bool,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT role_id, platform_scoped, tenant_id, resource_set_id, realm_id
             FROM user_role_mappings",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(role_id, "rol_builtin_realm_administrator");
        assert!(!platform_scoped);
        assert!(tenant_id.is_none());
        assert!(resource_set_id.is_none());
        assert_eq!(realm_id.as_deref(), Some("rlm_standalone"));
    }
}
