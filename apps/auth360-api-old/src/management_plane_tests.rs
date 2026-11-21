//! Cross-cutting tests for the management plane.
//!
//! The per-module tests prove each behaviour in isolation. These prove the properties that only
//! show up when the modules are combined: that one management User's authority in two Tenants is
//! genuinely independent, and that the public onboarding surface discloses nothing about who
//! already exists.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, Response, StatusCode},
    middleware::from_fn_with_state,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    communication::TestCommunication,
    config::SecurityConfig,
    management_identity::{
        public_router, require_management,
        tests::{decode, signup},
    },
};

const PASSWORD: &str = "correct horse battery";

fn management_plane(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
    let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
        .with_communication(communication);
    public_router()
        .merge(
            crate::management_authorization::router()
                .merge(crate::tenant_onboarding::router())
                .merge(crate::tenant_directory::router())
                .merge(crate::tenant_groups::router())
                .merge(crate::tenant_realms::router())
                .merge(crate::tenant_resource_sets::router())
                .merge(crate::tenant_roles::router())
                .layer(from_fn_with_state(state.clone(), require_management)),
        )
        .with_state(state)
}

async fn public(app: &Router, uri: &str, body: Value) -> Response<Body> {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn authenticated(
    app: &Router,
    method: Method,
    uri: &str,
    session: &str,
    body: Option<Value>,
) -> Response<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("auth360_management_session={session}"));
    let body = match body {
        Some(body) => {
            request = request.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&body).unwrap())
        }
        None => Body::empty(),
    };
    app.clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
}

/// Status and body together, so two responses can be compared byte for byte.
async fn observable(response: Response<Body>) -> (StatusCode, Vec<u8>) {
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, body.to_vec())
}

async fn owner(app: &Router, communication: &TestCommunication, email: &str) -> (String, String) {
    let verified = signup(app, communication, email).await;
    (
        verified["session_handle"].as_str().unwrap().to_owned(),
        verified["tenant_id"].as_str().unwrap().to_owned(),
    )
}

async fn user_id(pool: &PgPool, email: &str) -> String {
    sqlx::query_scalar("SELECT user_id FROM user_identifiers WHERE normalized_value=$1")
        .bind(email)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn built_in_set(pool: &PgPool, tenant: &str) -> String {
    sqlx::query_scalar("SELECT id FROM resource_sets WHERE tenant_id=$1 AND built_in")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn permissions(app: &Router, session: &str, tenant: &str) -> Vec<String> {
    let held: Value = decode(
        authenticated(
            app,
            Method::GET,
            &format!("/tenants/{tenant}/permissions"),
            session,
            None,
        )
        .await,
    )
    .await;
    held["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect()
}

/// One management User belonging to two Tenants holds two independent sets of authority, and
/// losing one Tenant does not touch the other.
#[sqlx::test(migrations = "./migrations")]
async fn a_user_in_two_tenants_holds_independent_authority(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = management_plane(pool.clone(), communication.clone());
    let (first_session, first) = owner(&app, &communication, "first@example.test").await;
    let (second_session, second) = owner(&app, &communication, "second@example.test").await;
    let (member_session, own_tenant) = owner(&app, &communication, "member@example.test").await;
    let member = user_id(&pool, "member@example.test").await;

    for (session, tenant) in [(&first_session, &first), (&second_session, &second)] {
        let joined = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            session,
            Some(json!({ "email": "member@example.test", "membership_role": "member" })),
        )
        .await;
        assert_eq!(joined.status(), StatusCode::CREATED);
    }

    // Auditor in one Tenant, developer in the other. One User, one credential, one identity.
    for (session, tenant, role) in [
        (&first_session, &first, "rol_builtin_auditor"),
        (&second_session, &second, "rol_builtin_developer"),
    ] {
        let granted = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            session,
            Some(json!({
                "user_id": member,
                "role_id": role,
                "resource_set_id": built_in_set(&pool, tenant).await,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(granted.status(), StatusCode::CREATED);
    }

    let in_first = permissions(&app, &member_session, &first).await;
    let in_second = permissions(&app, &member_session, &second).await;
    assert!(
        in_first.contains(&"user:read".to_owned()),
        "auditor reads users"
    );
    assert!(
        !in_first.contains(&"client:write".to_owned()),
        "auditor does not write clients"
    );
    assert!(
        in_second.contains(&"client:write".to_owned()),
        "developer writes clients"
    );
    assert!(
        !in_second.contains(&"user:read".to_owned()),
        "developer does not read users"
    );

    let credentials: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_credentials WHERE user_id=$1")
            .bind(&member)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(credentials, 1, "three Tenants, still one credential");

    // Losing the first Tenant leaves the second and their own untouched.
    let revoked = authenticated(
        &app,
        Method::POST,
        &format!("/tenants/{first}/users/{member}/revoke"),
        &first_session,
        None,
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);

    let gone = authenticated(
        &app,
        Method::GET,
        &format!("/tenants/{first}/permissions"),
        &member_session,
        None,
    )
    .await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    assert_eq!(permissions(&app, &member_session, &second).await, in_second);

    let listed: Value =
        decode(authenticated(&app, Method::GET, "/tenants", &member_session, None).await).await;
    let ids: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["tenant_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&second.as_str()));
    assert!(ids.contains(&own_tenant.as_str()));
    assert!(!ids.contains(&first.as_str()));

    // The session itself survives: losing a Tenant is not losing your account.
    let still_signed_in = authenticated(
        &app,
        Method::GET,
        &format!("/tenants/{own_tenant}/permissions"),
        &member_session,
        None,
    )
    .await;
    assert_eq!(still_signed_in.status(), StatusCode::OK);
}

/// Public signup, resend, and authentication say the same thing whether or not the address is
/// already a management User.
#[sqlx::test(migrations = "./migrations")]
async fn the_public_onboarding_surface_does_not_disclose_who_exists(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = management_plane(pool.clone(), communication.clone());
    owner(&app, &communication, "registered@example.test").await;

    let body = |email: &str| {
        json!({
            "email": email,
            "display_name": "Someone",
            "tenant_name": format!("Space for {email}"),
            "password": PASSWORD
        })
    };

    let registered =
        observable(public(&app, "/signup/start", body("registered@example.test")).await).await;
    let unknown =
        observable(public(&app, "/signup/start", body("unknown@example.test")).await).await;
    assert_eq!(
        registered, unknown,
        "signup must not reveal that an address is already claimed"
    );

    // The difference is only in what is *sent*: a claimed address gets no new verification link.
    let sent_to_registered = communication
        .messages()
        .into_iter()
        .filter(|(kind, recipient, _)| {
            kind == "verify_signup" && recipient == "registered@example.test"
        })
        .count();
    assert_eq!(
        sent_to_registered, 1,
        "only the original signup mailed the registered address"
    );

    let registered = observable(
        public(
            &app,
            "/signup/resend",
            json!({ "email": "registered@example.test" }),
        )
        .await,
    )
    .await;
    let unknown = observable(
        public(
            &app,
            "/signup/resend",
            json!({ "email": "nobody@example.test" }),
        )
        .await,
    )
    .await;
    assert_eq!(
        registered, unknown,
        "resend must not reveal known addresses"
    );

    // Authentication: wrong password against a real User, and any password against one that does
    // not exist, are the same rejection.
    let wrong = observable(
        public(
            &app,
            "/authenticate",
            json!({ "email": "registered@example.test", "password": "not the password" }),
        )
        .await,
    )
    .await;
    let absent = observable(
        public(
            &app,
            "/authenticate",
            json!({ "email": "nobody@example.test", "password": PASSWORD }),
        )
        .await,
    )
    .await;
    assert_eq!(
        wrong, absent,
        "login must not distinguish unknown from wrong"
    );
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
}

/// A pending signup for an address that gets claimed in the meantime must not become a second
/// User for that address.
#[sqlx::test(migrations = "./migrations")]
async fn a_pending_signup_cannot_claim_an_address_that_was_verified_first(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = management_plane(pool.clone(), communication.clone());

    // Two signups start for the same address; the second replaces the first's secret.
    let start = |email: &str, tenant: &str| {
        json!({
            "email": email,
            "display_name": "Someone",
            "tenant_name": tenant,
            "password": PASSWORD
        })
    };
    public(
        &app,
        "/signup/start",
        start("contested@example.test", "First"),
    )
    .await;
    let first_token = signup_token(&communication);
    public(
        &app,
        "/signup/start",
        start("contested@example.test", "Second"),
    )
    .await;
    let second_token = signup_token(&communication);
    assert_ne!(first_token, second_token);

    let accepted = public(&app, "/signup/verify", json!({ "token": second_token })).await;
    assert_eq!(accepted.status(), StatusCode::OK);

    // The superseded link is dead, and no second User or Tenant exists for the address.
    let stale = public(&app, "/signup/verify", json!({ "token": first_token })).await;
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

    let users: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM user_identifiers WHERE normalized_value='contested@example.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(users, 1);
    let tenants: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants WHERE name LIKE 'First%'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tenants, 0, "the abandoned signup created nothing");
}

fn signup_token(communication: &TestCommunication) -> String {
    let action_url = communication
        .messages()
        .into_iter()
        .rev()
        .find(|message| message.0 == "verify_signup")
        .expect("verification message")
        .2;
    Url::parse(&action_url)
        .unwrap()
        .query_pairs()
        .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
        .expect("token")
}
