//! Persisted session concurrency and provider-outage behavior against a bounded HTTP fixture.
use auth360_platform_adapters::{
    authentication::{Authentication, OidcConfig},
    enrollment::enroll_validated_human,
    postgres::initialize,
};
use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};
use identity_core_adapters::{envelope::LocalSecretEnvelope, opaque_token::HmacTokenProtector};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use sqlx::{Connection, Executor, PgConnection, PgPool};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use uuid::Uuid;
#[derive(Default)]
struct Provider {
    outage: AtomicBool,
    inactive: AtomicBool,
    refreshes: AtomicUsize,
}
async fn introspect(State(state): State<Arc<Provider>>) -> axum::response::Response {
    if state.outage.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(serde_json::json!({"active":!state.inactive.load(Ordering::SeqCst),"iss":"http://localhost:3102/directories/test","sub":"human","client_id":"client","scope":"openid profile email"})).into_response()
}
async fn refresh(State(state): State<Arc<Provider>>) -> axum::response::Response {
    state.refreshes.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    if state.outage.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(serde_json::json!({"access_token":"access-2","refresh_token":"refresh-2","token_type":"Bearer","expires_in":300})).into_response()
}
async fn revoke(State(state): State<Arc<Provider>>) -> StatusCode {
    if state.outage.load(Ordering::SeqCst) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    }
}
async fn session(
    pool: &PgPool,
    installation: Uuid,
    principal: Uuid,
    expired_access: bool,
) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let protector = HmacTokenProtector::new(&[31; 32]);
    let secret = protector.generate().unwrap();
    let context = |purpose| TokenContext {
        scope: IdentityScope::Management,
        subject: IdentityId::from_uuid(installation),
        purpose,
    };
    let envelope = LocalSecretEnvelope::new(&[32; 32]).unwrap();
    let payload=serde_json::to_vec(&serde_json::json!({"access_token":"access-1","refresh_token":"refresh-1","subject":"human","email":"verified@example.test","email_verified":true,"access_expires_at":chrono::Utc::now().timestamp()+if expired_access{-1}else{300}})).unwrap();
    let protected = envelope
        .seal(
            EnvelopeContext {
                token: context(TokenPurpose::ProviderSecret),
                record: IdentityId::from_uuid(id),
            },
            &payload,
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO platform_sessions(id,principal_id,verifier,protected_tokens,absolute_expires_at) VALUES($1,$2,$3,$4,now()+interval '8 hours')").bind(id).bind(principal).bind(protector.derive(context(TokenPurpose::Session),&secret).expose_bytes().as_slice()).bind(protected).execute(pool).await.unwrap();
    (id, format!("{id}.{}", secret.expose_secret()))
}
#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn refresh_race_outage_revocation_expiry_and_logout() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_session_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let installation = Uuid::new_v4();
    let pool = initialize(
        &format!("{}/{name}", url.rsplit_once('/').unwrap().0),
        installation,
    )
    .await
    .unwrap();
    let provider = Arc::new(Provider::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/directories/test/oauth/introspect", post(introspect))
        .route("/directories/test/oauth/token", post(refresh))
        .route("/directories/test/oauth/revoke", post(revoke))
        .with_state(provider.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let auth = Authentication::new(
        pool.clone(),
        OidcConfig {
            issuer: "http://localhost:3102/directories/test".into(),
            internal_origin: format!("http://{address}"),
            client_id: "client".into(),
            client_secret: "fixture-confidential-secret".into(),
            redirect_uri: "http://localhost:3000/auth/callback".into(),
        },
        installation,
        &[31; 32],
        &[32; 32],
    )
    .unwrap();
    let principal =
        enroll_validated_human(&pool, "http://localhost:3102/directories/test", "human")
            .await
            .unwrap()
            .principal_id;
    let (_, handle) = session(&pool, installation, principal, true).await;
    let (a, b) = tokio::join!(auth.authenticate(&handle), auth.authenticate(&handle));
    assert!(a.is_ok() || b.is_ok());
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 1);
    assert!(auth.authenticate(&handle).await.is_ok());
    provider.outage.store(true, Ordering::SeqCst);
    assert!(matches!(
        auth.authenticate(&handle).await,
        Err(auth360_platform_adapters::authentication::Error::Unavailable)
    ));
    auth.logout(&handle).await.unwrap();
    provider.outage.store(false, Ordering::SeqCst);
    assert!(auth.authenticate(&handle).await.is_err());
    auth.cleanup().await.unwrap();
    let (_, handle) = session(&pool, installation, principal, false).await;
    provider.inactive.store(true, Ordering::SeqCst);
    assert!(auth.authenticate(&handle).await.is_err());
    provider.inactive.store(false, Ordering::SeqCst);
    assert!(auth.authenticate(&handle).await.is_err());
    let (id, handle) = session(&pool, installation, principal, false).await;
    sqlx::query(
        "UPDATE platform_sessions SET last_seen_at=now()-interval '31 minutes' WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(auth.authenticate(&handle).await.is_err());
    let (id, handle) = session(&pool, installation, principal, true).await;
    sqlx::query("UPDATE platform_sessions SET refresh_state='refreshing',refresh_started_at=now()-interval '31 seconds' WHERE id=$1").bind(id).execute(&pool).await.unwrap();
    let count = provider.refreshes.load(Ordering::SeqCst);
    assert!(auth.authenticate(&handle).await.is_err());
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), count);
    let (_, handle) = session(&pool, installation, principal, true).await;
    let (a, b) = tokio::join!(auth.authenticate(&handle), async {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        auth.logout(&handle).await
    });
    assert!(a.is_err());
    assert!(b.is_ok());
    assert!(auth.authenticate(&handle).await.is_err());
    sqlx::query("UPDATE platform_sessions SET revoked_at=now()-interval '25 hours',refresh_state='reauthenticate',refresh_started_at=NULL").execute(&pool).await.unwrap();
    auth.cleanup().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    let (_, handle) = session(&pool, installation, principal, false).await;
    let platform_auth = Authentication::new(
        pool.clone(),
        OidcConfig {
            issuer: "http://localhost:3102/directories/test".into(),
            internal_origin: format!("http://{address}"),
            client_id: "client".into(),
            client_secret: "fixture-confidential-secret".into(),
            redirect_uri: "http://localhost:3000/auth/callback".into(),
        },
        installation,
        &[31; 32],
        &[32; 32],
    )
    .unwrap();
    let bff = "fixture-bff-key-that-is-at-least-forty-three-characters";
    let platform =
        auth360_platform_adapters::http::router(auth360_platform_adapters::http::StateData {
            authentication: platform_auth,
            pool: pool.clone(),
            bff_keys: vec![bff.into()],
            invitations: auth360_platform_adapters::invitations::Invitations::new(
                pool.clone(),
                &[31; 32],
                &[32; 32],
                "http://localhost:3000".into(),
            )
            .unwrap(),
            envelope: LocalSecretEnvelope::new(&[32; 32]).unwrap(),
        })
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_address = listener.local_addr().unwrap();
    let platform_server =
        tokio::spawn(async move { axum::serve(listener, platform).await.unwrap() });
    let workspace: Uuid =
        sqlx::query_scalar("SELECT id FROM platform_workspaces WHERE personal_principal_id=$1")
            .bind(principal)
            .fetch_one(&pool)
            .await
            .unwrap();
    let client = reqwest::Client::new();
    assert_eq!(
        client
            .get(format!("http://{platform_address}/health/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK,
    );
    auth360_platform_adapters::entitlements::configure(
        &pool,
        auth360_platform_adapters::entitlements::Policy {
            revision: 1,
            enabled: true,
            paid_limit: None,
            upgrade_url: None,
        },
        "fixture",
    )
    .await
    .unwrap();
    let denied_team = client
        .post(format!("http://{platform_address}/v1/workspaces"))
        .header("x-auth360-bff-key", bff)
        .header("x-auth360-session", &handle)
        .json(&serde_json::json!({"name":"Additional workspace"}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_team.status().as_u16(), 403);
    let endpoint = format!("http://{platform_address}/v1/workspaces/{workspace}/deployments");
    for (product, status, code) in [
        ("unknown", 404, "not_found"),
        ("workforce-identity", 422, "product_unavailable"),
        ("customer-identity", 202, ""),
    ] {
        let response=client.post(&endpoint).header("x-auth360-bff-key",bff).header("x-auth360-session",&handle).json(&serde_json::json!({"product":product,"name":"HTTP fixture","administrator_identifier":"operator@example.test","idempotency_key":"http-fixture-create"})).send().await.unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(response.headers().contains_key("x-request-id"));
        let body: serde_json::Value = response.json().await.unwrap();
        if status != 202 {
            assert_eq!(body["error"], code);
        }
    }

    for (path, field, expected) in [
        ("entitlements", "used", serde_json::json!(1)),
        (
            "provisioning-context",
            "presentation",
            serde_json::json!("local_developer"),
        ),
    ] {
        let response = client
            .get(format!(
                "http://{platform_address}/v1/workspaces/{workspace}/{path}"
            ))
            .header("x-auth360-bff-key", bff)
            .header("x-auth360-session", &handle)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body[field], expected);
        let foreign = client
            .get(format!(
                "http://{platform_address}/v1/workspaces/{}/{path}",
                Uuid::new_v4()
            ))
            .header("x-auth360-bff-key", bff)
            .header("x-auth360-session", &handle)
            .send()
            .await
            .unwrap();
        assert_eq!(foreign.status().as_u16(), 404);
    }
    let exhausted = client.post(&endpoint).header("x-auth360-bff-key",bff).header("x-auth360-session",&handle).json(&serde_json::json!({"product":"customer-identity","name":"Second","administrator_identifier":"operator@example.test","idempotency_key":"http-second-request"})).send().await.unwrap();
    assert_eq!(exhausted.status().as_u16(), 429);
    assert_eq!(
        exhausted.json::<serde_json::Value>().await.unwrap()["error"],
        "entitlement_limit_reached"
    );
    sqlx::query(
        "UPDATE platform_memberships SET role='viewer' WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(workspace)
    .bind(principal)
    .execute(&pool)
    .await
    .unwrap();
    let summary = client
        .get(format!(
            "http://{platform_address}/v1/workspaces/{workspace}/entitlements"
        ))
        .header("x-auth360-bff-key", bff)
        .header("x-auth360-session", &handle)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(summary["reason"], "forbidden");
    assert_eq!(summary["can_create"], false);
    sqlx::query(
        "UPDATE platform_memberships SET role='owner' WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(workspace)
    .bind(principal)
    .execute(&pool)
    .await
    .unwrap();
    // Presentation reflects trusted runtime selection and fails closed on missing metadata.
    sqlx::query("UPDATE platform_runtime SET backend='kubernetes' WHERE singleton")
        .execute(&pool)
        .await
        .unwrap();
    let context = client
        .get(format!(
            "http://{platform_address}/v1/workspaces/{workspace}/provisioning-context"
        ))
        .header("x-auth360-bff-key", bff)
        .header("x-auth360-session", &handle)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(context["presentation"], "managed");
    sqlx::query("DELETE FROM platform_runtime")
        .execute(&pool)
        .await
        .unwrap();
    let missing = client
        .get(format!(
            "http://{platform_address}/v1/workspaces/{workspace}/provisioning-context"
        ))
        .header("x-auth360-bff-key", bff)
        .header("x-auth360-session", &handle)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 503);
    sqlx::query(
        "INSERT INTO platform_runtime VALUES(true,'compose','http://localhost:3000','localhost')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_jobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let invalid = client
        .post(&endpoint)
        .header("x-auth360-bff-key", bff)
        .header("x-auth360-session", &handle)
        .json(&serde_json::json!({"password":"never-echo-this-secret-canary"}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status().as_u16(), 400);
    assert!(!invalid.text().await.unwrap().contains("never-echo"));
    // Pagination preserves membership scope, has no duplicates and terminates.
    for index in 0..102 {
        // A user can join more teams than they may create. Seed membership
        // pagination independently of the public creation admission policy.
        let workspace = Uuid::new_v4();
        sqlx::query("INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team',$2)")
            .bind(workspace)
            .bind(format!("Page fixture {index}"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'viewer')")
            .bind(workspace).bind(principal).execute(&pool).await.unwrap();
    }
    let mut cursor = None::<String>;
    let mut seen = std::collections::HashSet::new();
    loop {
        let mut url = format!("http://{platform_address}/v1/me");
        if let Some(after) = &cursor {
            url.push_str(&format!("?after={after}"));
        }
        let response = client
            .get(&url)
            .header("x-auth360-bff-key", bff)
            .header("x-auth360-session", &handle)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let page: serde_json::Value = response.json().await.unwrap();
        let rows = page["workspaces"].as_array().unwrap();
        assert!(rows.len() <= 100);
        for row in rows {
            assert!(seen.insert(row["id"].as_str().unwrap().to_owned()));
        }
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen.len(), 103);
    // Detailed reports are role-gated at the HTTP boundary and bounded even
    // when the workspace has more than one page of audit history.
    for _ in 0..101 {
        sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,'fixture.report',$2)")
            .bind(Uuid::new_v4()).bind(workspace).bind(principal).execute(&pool).await.unwrap();
    }
    for (role, expected) in [("business_analyst", 200), ("viewer", 403)] {
        sqlx::query(
            "UPDATE platform_memberships SET role=$3 WHERE workspace_id=$1 AND principal_id=$2",
        )
        .bind(workspace)
        .bind(principal)
        .bind(role)
        .execute(&pool)
        .await
        .unwrap();
        let response = client
            .get(format!(
                "http://{platform_address}/v1/workspaces/{workspace}/reports"
            ))
            .header("x-auth360-bff-key", bff)
            .header("x-auth360-session", &handle)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let page: serde_json::Value = response.json().await.unwrap();
        if expected == 200 {
            let rows = page["items"].as_array().unwrap();
            assert_eq!(rows.len(), 100);
            assert!(page["next_cursor"].is_string());
            for row in rows {
                let keys: std::collections::BTreeSet<_> = row
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                assert_eq!(
                    keys,
                    ["id", "actor_id", "action", "resource_id", "created_at"]
                        .into_iter()
                        .collect()
                );
            }
        } else {
            assert!(page.get("items").is_none());
        }
    }
    // Revoked membership is denied on the next HTTP read, including stale pages.
    sqlx::query("DELETE FROM platform_memberships WHERE workspace_id=$1 AND principal_id=$2")
        .bind(workspace)
        .bind(principal)
        .execute(&pool)
        .await
        .unwrap();
    let response = client
        .get(format!(
            "http://{platform_address}/v1/workspaces/{workspace}"
        ))
        .header("x-auth360-bff-key", bff)
        .header("x-auth360-session", &handle)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
    platform_server.abort();
    server.abort();
    let _ = platform_server.await;
    let _ = server.await;
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn login_start_does_not_wait_for_the_worker_maintenance_guard() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_login_lock_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let database = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
    let installation = Uuid::new_v4();
    let pool = initialize(&database, installation).await.unwrap();
    let mut worker = PgConnection::connect(&database).await.unwrap();
    // The production worker holds this shared lock for its whole lifetime.
    sqlx::query("SELECT pg_advisory_lock_shared(36032002)")
        .execute(&mut worker)
        .await
        .unwrap();
    let auth = Authentication::new(
        pool.clone(),
        OidcConfig {
            issuer: "http://localhost:3102/directories/test".into(),
            internal_origin: "http://localhost:3102".into(),
            client_id: "fixture-client".into(),
            client_secret: "fixture-confidential-secret".into(),
            redirect_uri: "http://localhost:3000/auth/callback".into(),
        },
        installation,
        &[31; 32],
        &[32; 32],
    )
    .unwrap();
    let result =
        tokio::time::timeout(std::time::Duration::from_secs(5), auth.start("/workspaces")).await;
    worker.close().await.unwrap();
    let succeeded = result.is_ok_and(|result| result.is_ok());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_login_transactions")
        .fetch_one(&pool)
        .await
        .unwrap();
    drop(auth);
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {name}").as_str())
        .await
        .unwrap();
    assert!(
        succeeded,
        "login must complete while the worker holds its maintenance guard"
    );
    assert_eq!(count, 1);
}
