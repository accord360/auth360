//! Customer migrations and readiness remain within the role-selected schema.
use customer_identity_adapters::{
    config::Config, postgres::PostgresProbe, telemetry::Measurements,
};
use customer_identity_application::ReadinessProbe;
use opentelemetry::metrics::MeterProvider;

#[tokio::test]
#[ignore = "requires CUSTOMER_SCHEMA_TEST_URL pointing to an isolated initialized schema"]
async fn selected_schema_initialization_and_restart() {
    let url = std::env::var("CUSTOMER_SCHEMA_TEST_URL").unwrap();
    let config = Config::parse(|key| match key {
        "CUSTOMER_DATABASE_URL" => Some(url.clone()),
        _ => None,
    })
    .unwrap();
    let metrics =
        || Measurements::new(opentelemetry_sdk::metrics::SdkMeterProvider::default().meter("test"));
    let first = PostgresProbe::initialize(&config, metrics()).await.unwrap();
    let second = PostgresProbe::initialize(&config, metrics()).await.unwrap();
    first.check().await.unwrap();
    let pool = first.pool();
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(schema, "platform_auth");
    assert!(
        sqlx::query("SELECT * FROM platform.platform_installation")
            .fetch_all(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("CREATE TABLE public.escape(id integer)")
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("CREATE SCHEMA escape")
            .execute(&pool)
            .await
            .is_err()
    );
    first.close().await;
    second.close().await;
}
