//! Real PostgreSQL profile reservation races and immutable public identity.
use auth360_platform_adapters::{
    deployments::{self, CreateDeployment, Error},
    postgres,
    runtime::{self, Runtime},
};
use sqlx::{Connection, Executor, PgConnection};
use uuid::Uuid;
#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn profile_reservation_races_retention_idempotency_and_drift() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_kube_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    let pool = postgres::initialize(&format!("{base}/{name}"), Uuid::new_v4())
        .await
        .unwrap();
    let profile = Uuid::new_v4();
    let mut config = Runtime {
        backend: "kubernetes".into(),
        ui_origin: "https://demo.example.test".into(),
        api_domain: "ci.example.test".into(),
        profiles: vec![profile],
    };
    runtime::initialize(&pool, &config).await.unwrap();
    let actor = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_principals(id,issuer,subject) VALUES($1,'https://issuer.test','subject')").bind(actor).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team','Fixture')")
        .bind(workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'developer')").bind(workspace).bind(actor).execute(&pool).await.unwrap();
    let input = |key: &str| CreateDeployment {
        product: "customer-identity".into(),
        name: "Fixture".into(),
        administrator_identifier: "owner@example.test".into(),
        idempotency_key: key.into(),
    };
    let (a, b) = tokio::join!(
        deployments::create(&pool, workspace, actor, input("request-one")),
        deployments::create(&pool, workspace, actor, input("request-two"))
    );
    let (id, key) = match (a, b) {
        (Ok(id), Err(Error::Quota)) => (id, "request-one"),
        (Err(Error::Quota), Ok(id)) => (id, "request-two"),
        _ => panic!("exactly one profile must be reserved"),
    };
    assert_eq!(
        deployments::create(&pool, workspace, actor, input(key))
            .await
            .unwrap(),
        id
    );
    let view = deployments::list(&pool, workspace, actor, None)
        .await
        .unwrap();
    assert_eq!(view.len(), 1);
    assert_eq!(view[0].api_origin, format!("https://{id}.ci.example.test"));
    assert_eq!(view[0].ui_base_path, format!("/customer-identity/{id}"));
    assert!(
        sqlx::query("UPDATE platform_deployments SET api_origin='https://other.test' WHERE id=$1")
            .bind(id)
            .execute(&pool)
            .await
            .is_err()
    );
    sqlx::query(
        "UPDATE platform_deployments SET status='retired',desired_state='retired' WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        deployments::create(&pool, workspace, actor, input("after-retirement"))
            .await
            .err(),
        Some(Error::Quota)
    );
    config.api_domain = "changed.example.test".into();
    assert_eq!(
        runtime::initialize(&pool, &config).await.err(),
        Some(Error::Conflict)
    );
    config.api_domain = "ci.example.test".into();
    config.profiles.clear();
    assert_eq!(
        runtime::initialize(&pool, &config).await.err(),
        Some(Error::Conflict)
    );
    config.profiles = vec![profile, Uuid::new_v4()];
    runtime::initialize(&pool, &config).await.unwrap();
    assert!(
        deployments::create(&pool, workspace, actor, input("additional-profile"))
            .await
            .is_ok()
    );
    let mut invalid = input("hostile-request");
    invalid.product = "workforce-identity".into();
    assert_eq!(
        deployments::create(&pool, workspace, actor, invalid)
            .await
            .err(),
        Some(Error::ProductUnavailable)
    );
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}
