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
    auth360_platform_adapters::entitlements::configure(
        &pool,
        auth360_platform_adapters::entitlements::Policy {
            revision: 1,
            enabled: true,
            paid_limit: Some(3),
            upgrade_url: None,
        },
        "fixture",
    )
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
    sqlx::query("INSERT INTO platform_entitlement_accounts(principal_id,plan) VALUES($1,'paid')")
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
    auth360_platform_adapters::entitlements::map_workspace(&pool, workspace, actor, "fixture")
        .await
        .unwrap();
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
    assert_eq!(
        view[0].ui_origin,
        format!("https://{id}.customer.demo.example.test")
    );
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

#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn existing_compose_upgrade_preserves_retained_identity_and_material() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_upgrade_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    let fixture_url = format!("{base}/{name}");
    let old = sqlx::PgPool::connect(&fixture_url).await.unwrap();
    let mut prior = sqlx::migrate!("./migrations");
    prior.migrations = std::borrow::Cow::Owned(prior.iter().take(5).cloned().collect());
    prior.run(&old).await.unwrap();
    let installation = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    let deployment = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_installation(singleton,product,installation_id,schema_version) VALUES(true,'auth360-platform',$1,5)").bind(installation).execute(&old).await.unwrap();
    sqlx::query(
        "INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team','Existing fixture')",
    )
    .bind(workspace)
    .execute(&old)
    .await
    .unwrap();
    sqlx::query("INSERT INTO platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port) VALUES($1,$2,'Retained fixture','customer_identity','owner@example.test','ready','running','local-v1',32980,33980)").bind(workspace).bind(deployment).execute(&old).await.unwrap();
    sqlx::query("INSERT INTO platform_deployment_secrets(workspace_id,deployment_id,protected_config) VALUES($1,$2,$3)").bind(workspace).bind(deployment).bind(b"opaque-retained-fixture".as_slice()).execute(&old).await.unwrap();
    old.close().await;
    let upgraded = postgres::initialize(&fixture_url, installation)
        .await
        .unwrap();
    let row:(String,String,String,String,i32,i32,Option<Uuid>)=sqlx::query_as("SELECT backend,api_origin,ui_origin,ui_base_path,api_port,ui_port,custody_profile FROM platform_deployments WHERE id=$1").bind(deployment).fetch_one(&upgraded).await.unwrap();
    assert_eq!(
        row,
        (
            "compose".into(),
            "http://localhost:32980".into(),
            "http://localhost:3000".into(),
            format!("/customer-identity/{deployment}"),
            32980,
            33980,
            None
        )
    );
    let protected: Vec<u8> = sqlx::query_scalar(
        "SELECT protected_config FROM platform_deployment_secrets WHERE deployment_id=$1",
    )
    .bind(deployment)
    .fetch_one(&upgraded)
    .await
    .unwrap();
    assert_eq!(protected, b"opaque-retained-fixture");
    assert_eq!(
        runtime::initialize(
            &upgraded,
            &Runtime {
                backend: "kubernetes".into(),
                ui_origin: "https://demo.example.test".into(),
                api_domain: "ci.example.test".into(),
                profiles: vec![Uuid::new_v4()]
            }
        )
        .await
        .err(),
        Some(Error::Conflict)
    );
    upgraded.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}

/// Changing the naming rule for new rows cannot migrate an adopted browser RP.
#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn new_customer_namespace_preserves_adopted_identity() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_domain_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let pool = postgres::initialize(
        &format!("{}/{name}", url.rsplit_once('/').unwrap().0),
        Uuid::new_v4(),
    )
    .await
    .unwrap();
    let mut config = Runtime {
        backend: "kubernetes".into(),
        ui_origin: "https://auth360cloud.com".into(),
        api_domain: "api.customer.auth360cloud.com".into(),
        profiles: vec![Uuid::new_v4(), Uuid::new_v4()],
    };
    runtime::initialize(&pool, &config).await.unwrap();
    let actor = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    let old = Uuid::new_v4();
    let old_origin = format!("https://{old}.auth360cloud.com");
    sqlx::query("INSERT INTO platform_principals(id,issuer,subject) VALUES($1,'https://login-api.auth360cloud.com/directories/fixture','fixture-human')").bind(actor).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team','Domain fixture')")
        .bind(workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(workspace)
    .bind(actor)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port,backend,custody_profile,api_origin,ui_origin,ui_base_path) VALUES($1,$2,'Retained','customer_identity','fixture@example.test','ready','running','kubernetes-v1',32000,33000,'kubernetes',$3,$4,$5,$6)")
        .bind(workspace).bind(old).bind(config.profiles[0]).bind(format!("https://{old}.api.customer.auth360cloud.com"))
        .bind(&old_origin).bind(format!("/customer-identity/{old}")).execute(&pool).await.unwrap();
    runtime::initialize(&pool, &config).await.unwrap();
    sqlx::query("INSERT INTO platform_entitlement_accounts(principal_id,plan) VALUES($1,'paid')")
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
    auth360_platform_adapters::entitlements::map_workspace(&pool, workspace, actor, "fixture")
        .await
        .unwrap();
    auth360_platform_adapters::entitlements::configure(
        &pool,
        auth360_platform_adapters::entitlements::Policy {
            revision: 1,
            enabled: true,
            paid_limit: Some(3),
            upgrade_url: None,
        },
        "fixture",
    )
    .await
    .unwrap();
    let new = deployments::create(
        &pool,
        workspace,
        actor,
        CreateDeployment {
            product: "customer-identity".into(),
            name: "New namespace".into(),
            administrator_identifier: "fixture@example.test".into(),
            idempotency_key: "domain-layout-fixture".into(),
        },
    )
    .await
    .unwrap();
    let deployments = deployments::list(&pool, workspace, actor, None)
        .await
        .unwrap();
    assert_eq!(
        deployments
            .iter()
            .find(|row| row.id == old)
            .unwrap()
            .ui_origin,
        old_origin
    );
    assert_eq!(
        deployments
            .iter()
            .find(|row| row.id == new)
            .unwrap()
            .ui_origin,
        format!("https://{new}.customer.auth360cloud.com")
    );
    assert_eq!(
        deployments
            .iter()
            .find(|row| row.id == new)
            .unwrap()
            .api_origin,
        format!("https://{new}.api.customer.auth360cloud.com")
    );
    assert!(
        sqlx::query("UPDATE platform_deployments SET ui_origin=$2 WHERE id=$1")
            .bind(old)
            .bind(format!("https://{old}.customer.auth360cloud.com"))
            .execute(&pool)
            .await
            .is_err()
    );
    config.ui_origin = "https://changed.example.test".into();
    assert_eq!(
        runtime::initialize(&pool, &config).await,
        Err(Error::Conflict)
    );
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}
