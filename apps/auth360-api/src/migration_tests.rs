use crate::contracts::realm::{
    OAuthApplicationType, RealmSecurityConfig, default_refresh_token_ttl_seconds,
};
use sqlx::PgPool;

/// The onboarding migration is additive: newly written legacy-shaped Realm policy JSON remains
/// readable by a binary that understands the expanded contract, while new Client columns keep a
/// secure value if an old writer omits them.
#[sqlx::test(migrations = "./migrations")]
async fn onboarding_migration_preserves_legacy_values_and_safe_client_defaults(pool: PgPool) {
    sqlx::query(
        "INSERT INTO realms(id,slug,name,issuer,security_config)
         VALUES($1,$2,$3,$4,$5)",
    )
    .bind("rlm_onboarding_migration")
    .bind("onboarding-migration")
    .bind("Onboarding migration")
    .bind("https://idp.example.test/realms/onboarding-migration")
    .bind(serde_json::json!({
        "oidc_enabled": false,
        "access_token_ttl_seconds": 600,
        "agent_token_ttl_seconds": 300,
        "authorization_code_ttl_seconds": 60,
        "refresh_token_rotation": true,
        "dpop_policy": "optional"
    }))
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO oauth_clients(
            id,realm_id,name,client_type,token_endpoint_auth_method,grant_types
         ) VALUES($1,$2,$3,'public','none',ARRAY['authorization_code']::TEXT[])",
    )
    .bind("cli_onboarding_migration")
    .bind("rlm_onboarding_migration")
    .bind("Legacy-shaped client")
    .execute(&pool)
    .await
    .unwrap();

    let policy: serde_json::Value =
        sqlx::query_scalar("SELECT security_config FROM realms WHERE id=$1")
            .bind("rlm_onboarding_migration")
            .fetch_one(&pool)
            .await
            .unwrap();
    let policy: RealmSecurityConfig = serde_json::from_value(policy).unwrap();
    assert_eq!(
        policy.refresh_token_ttl_seconds,
        default_refresh_token_ttl_seconds(),
        "a rollout-era Realm document without the additive key stays readable"
    );

    let (application_type, config_revision): (String, i64) =
        sqlx::query_as("SELECT application_type,config_revision FROM oauth_clients WHERE id=$1")
            .bind("cli_onboarding_migration")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(application_type, "single_page_web");
    assert_eq!(config_revision, 1);
    assert_eq!(
        serde_json::from_value::<OAuthApplicationType>(
            serde_json::Value::String(application_type,)
        )
        .unwrap(),
        OAuthApplicationType::SinglePageWeb
    );
}
