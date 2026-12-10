//! Abuse bounds use real transactions, including concurrent admissions at the cap.
use auth360_platform_adapters::{
    authentication::{Authentication, Error as AuthenticationError, OidcConfig},
    enrollment::enroll_validated_human,
    postgres, workspaces,
};
use sqlx::{Connection, Executor, PgConnection};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn concurrent_login_is_bounded_and_additional_workspaces_are_denied() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_security_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let installation = Uuid::new_v4();
    let pool = postgres::initialize(
        &format!("{}/{name}", url.rsplit_once('/').unwrap().0),
        installation,
    )
    .await
    .unwrap();
    let authentication = Authentication::new(
        pool.clone(),
        OidcConfig {
            issuer: "https://login.example.test/directories/fixture".into(),
            internal_origin: "http://auth360-login-api:3002".into(),
            client_id: "fixture".into(),
            client_secret: "fixture-secret".into(),
            redirect_uri: "https://auth360.example.test/auth/callback".into(),
        },
        installation,
        &[1; 32],
        &[2; 32],
    )
    .unwrap();
    // Seed only synthetic browser records in this newly created fixture database.
    sqlx::query("INSERT INTO platform_login_transactions(id,state_verifier,binding_verifier,protected_payload,return_path,expires_at) SELECT md5(g::text)::uuid,decode(md5(g::text),'hex'),''::bytea,''::bytea,'/workspaces',now()+interval '10 minutes' FROM generate_series(1,999) g")
        .execute(&pool).await.unwrap();
    let (first, second) = tokio::join!(
        authentication.start("/workspaces"),
        authentication.start("/workspaces")
    );
    assert!(matches!(
        (&first, &second),
        (Ok(_), Err(AuthenticationError::RateLimited))
            | (Err(AuthenticationError::RateLimited), Ok(_))
    ));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_login_transactions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1000);
    sqlx::query("UPDATE platform_login_transactions SET created_at=now()-interval '20 minutes',expires_at=now()-interval '10 minutes'").execute(&pool).await.unwrap();
    authentication.cleanup().await.unwrap();
    assert!(authentication.start("/workspaces").await.is_ok());

    let actor = enroll_validated_human(
        &pool,
        "https://login.example.test/directories/fixture",
        "fixture-human",
    )
    .await
    .unwrap()
    .principal_id;
    let (first, second) = tokio::join!(
        workspaces::create_team(&pool, actor, "Team"),
        workspaces::create_team(&pool, actor, "Concurrent")
    );
    assert_eq!(first, Err(workspaces::Error::Forbidden));
    assert_eq!(second, Err(workspaces::Error::Forbidden));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_audit a JOIN platform_workspaces w ON w.id=a.workspace_id WHERE a.actor_id=$1 AND a.action='workspace.created' AND w.kind='team'",
    )
    .bind(actor)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
    let personal: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_workspaces WHERE personal_principal_id=$1",
    )
    .bind(actor)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(personal, 1);
    pool.close().await;
    // A closing backend can briefly outlive the pool; only remove our UUID fixture.
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}
