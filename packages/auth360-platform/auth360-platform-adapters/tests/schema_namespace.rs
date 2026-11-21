//! Selected-schema migrations must not inspect or mutate sibling schemas.
use auth360_platform_adapters::postgres::initialize;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires PLATFORM_SCHEMA_TEST_URL pointing to an isolated initialized schema"]
async fn selected_schema_initialization_and_restart() {
    let url = std::env::var("PLATFORM_SCHEMA_TEST_URL").unwrap();
    let id = Uuid::new_v4();
    let first = initialize(&url, id).await.unwrap();
    let second = initialize(&url, id).await.unwrap();
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(schema, "platform");
    assert!(
        sqlx::query("SELECT * FROM platform_auth.customer_installation")
            .fetch_all(&first)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("CREATE TABLE public.escape(id integer)")
            .execute(&first)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("CREATE SCHEMA escape")
            .execute(&first)
            .await
            .is_err()
    );
    first.close().await;
    second.close().await;
}
