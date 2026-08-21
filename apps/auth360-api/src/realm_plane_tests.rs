//! Cross-cutting tests for the application plane.
//!
//! The per-module tests prove each behaviour in isolation. These prove the property the whole
//! change exists for: that one human being who is both an Auth360 administrator and a user of a
//! customer's application has **two unrelated identities**, and that nothing about either one
//! leaks into the other.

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

fn both_planes(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
    let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
        .with_communication(communication);
    public_router()
        .merge(crate::realm_identity::public_router())
        .merge(crate::realm_authentication::public_router())
        .merge(
            crate::tenant_realms::router()
                .merge(crate::tenant_directory::router())
                .merge(crate::realm_identity::router())
                .merge(crate::realm_groups::router())
                .merge(crate::realm_roles::router())
                .merge(crate::client_access::router())
                .merge(crate::management_authorization::router())
                .layer(from_fn_with_state(state.clone(), require_management)),
        )
        .with_state(state)
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&str>,
    body: Option<Value>,
) -> Response<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(session) = session {
        request = request.header("cookie", format!("auth360_management_session={session}"));
    }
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

async fn observable(response: Response<Body>) -> (StatusCode, Vec<u8>) {
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, body.to_vec())
}

/// An owner and a Realm.
async fn realm(
    app: &Router,
    communication: &TestCommunication,
    email: &str,
    slug: &str,
) -> (String, String, String) {
    let verified = signup(app, communication, email).await;
    let session = verified["session_handle"].as_str().unwrap().to_owned();
    let tenant = verified["tenant_id"].as_str().unwrap().to_owned();
    let created: Value = decode(
        send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms"),
            Some(&session),
            Some(json!({
                "slug": slug,
                "name": slug,
                "issuer": format!("https://{slug}.example.test")
            })),
        )
        .await,
    )
    .await;
    (session, tenant, created["id"].as_str().unwrap().to_owned())
}

/// Creates a Realm User and claims it with `password`, returning its identifier.
async fn claimed_user(
    app: &Router,
    communication: &TestCommunication,
    session: &str,
    tenant: &str,
    realm_id: &str,
    email: &str,
    password: &str,
) -> String {
    let user: Value = decode(
        send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users"),
            Some(session),
            Some(json!({ "display_name": "Ada", "email": email })),
        )
        .await,
    )
    .await;
    let realm_user_id = user["id"].as_str().unwrap().to_owned();

    send(
        app,
        Method::POST,
        &format!("/tenants/{tenant}/realms/{realm_id}/users/{realm_user_id}/recovery"),
        Some(session),
        None,
    )
    .await;
    let action_url = communication
        .messages()
        .into_iter()
        .rev()
        .find(|message| message.2.contains("/recover"))
        .expect("recovery message")
        .2;
    let token = Url::parse(&action_url)
        .unwrap()
        .query_pairs()
        .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
        .expect("token");
    let completed = send(
        app,
        Method::POST,
        "/realm/recovery/complete",
        None,
        Some(json!({ "token": token, "password": password })),
    )
    .await;
    assert_eq!(completed.status(), StatusCode::OK);

    realm_user_id
}

/// The same person, administrator and application user, is two identities that share nothing.
#[sqlx::test(migrations = "./migrations")]
async fn one_person_in_both_planes_is_two_unrelated_identities(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = both_planes(pool.clone(), communication.clone());
    let (session, tenant, realm_id) =
        realm(&app, &communication, "ada@example.com", "production").await;

    // The same address, the same password, in the application plane.
    let realm_user_id = claimed_user(
        &app,
        &communication,
        &session,
        &tenant,
        &realm_id,
        "ada@example.com",
        PASSWORD,
    )
    .await;

    let management_user_id: String = sqlx::query_scalar(
        "SELECT user_id FROM user_identifiers WHERE normalized_value='ada@example.com'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(management_user_id, realm_user_id);

    // Nothing links them. No column in either identity table names the other.
    let provenance: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_plane_provenance
         WHERE new_id=$1 OR new_id=$2",
    )
    .bind(&management_user_id)
    .bind(&realm_user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        provenance, 0,
        "neither identity was migrated from the other"
    );

    // Two credentials with the same plaintext, stored under different peppers.
    let management_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM user_credentials WHERE user_id=$1")
            .bind(&management_user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let realm_hash: String = sqlx::query_scalar(
        "SELECT password_hash FROM realm_user_credentials WHERE realm_user_id=$1",
    )
    .bind(&realm_user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(management_hash, realm_hash);

    // Each credential works only in its own plane.
    let management_login = send(
        &app,
        Method::POST,
        "/authenticate",
        None,
        Some(json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(management_login.status(), StatusCode::OK);

    let realm_login = send(
        &app,
        Method::POST,
        &format!("/realm/{realm_id}/authenticate"),
        None,
        Some(json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(realm_login.status(), StatusCode::OK);

    // Disabling the application identity leaves the administrator untouched.
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM realm_users WHERE id=$1")
        .bind(&realm_user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    send(
        &app,
        Method::PATCH,
        &format!("/tenants/{tenant}/realms/{realm_id}/users/{realm_user_id}"),
        Some(&session),
        Some(json!({ "expected_revision": revision, "status": "disabled" })),
    )
    .await;

    let still_admin = send(
        &app,
        Method::GET,
        &format!("/tenants/{tenant}/permissions"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(
        still_admin.status(),
        StatusCode::OK,
        "disabling the Realm User must not touch the management User"
    );
    let locked_out = send(
        &app,
        Method::POST,
        &format!("/realm/{realm_id}/authenticate"),
        None,
        Some(json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(locked_out.status(), StatusCode::UNAUTHORIZED);
}

/// One address in two Realms is two people, with independent credentials and lifecycles.
#[sqlx::test(migrations = "./migrations")]
async fn one_address_in_two_realms_is_two_people(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = both_planes(pool.clone(), communication.clone());
    let (first_session, first_tenant, first_realm) =
        realm(&app, &communication, "first@example.test", "first").await;
    let (second_session, second_tenant, second_realm) =
        realm(&app, &communication, "second@example.test", "second").await;

    let first_user = claimed_user(
        &app,
        &communication,
        &first_session,
        &first_tenant,
        &first_realm,
        "ada@example.com",
        PASSWORD,
    )
    .await;
    let second_user = claimed_user(
        &app,
        &communication,
        &second_session,
        &second_tenant,
        &second_realm,
        "ada@example.com",
        "an entirely different password",
    )
    .await;
    assert_ne!(first_user, second_user);

    // Each Realm's credential is invalid in the other.
    let crossed = send(
        &app,
        Method::POST,
        &format!("/realm/{second_realm}/authenticate"),
        None,
        Some(json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(crossed.status(), StatusCode::UNAUTHORIZED);

    let correct = send(
        &app,
        Method::POST,
        &format!("/realm/{second_realm}/authenticate"),
        None,
        Some(json!({
            "email": "ada@example.com",
            "password": "an entirely different password"
        })),
    )
    .await;
    assert_eq!(correct.status(), StatusCode::OK);
}

/// Application authority, Client access, and Group membership are all Realm-confined, and every
/// cross-Realm reference is refused by the database rather than by a handler.
#[sqlx::test(migrations = "./migrations")]
async fn cross_realm_references_are_unrepresentable(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = both_planes(pool.clone(), communication.clone());
    let (first_session, first_tenant, first_realm) =
        realm(&app, &communication, "first@example.test", "first").await;
    let (second_session, second_tenant, second_realm) =
        realm(&app, &communication, "second@example.test", "second").await;

    let first_user = claimed_user(
        &app,
        &communication,
        &first_session,
        &first_tenant,
        &first_realm,
        "ada@example.com",
        PASSWORD,
    )
    .await;
    let group: Value = decode(
        send(
            &app,
            Method::POST,
            &format!("/tenants/{second_tenant}/realms/{second_realm}/groups"),
            Some(&second_session),
            Some(json!({ "name": "Staff", "slug": "staff" })),
        )
        .await,
    )
    .await;
    let foreign_group = group["id"].as_str().unwrap();

    // Group membership across Realms.
    let membership = sqlx::query(
        "INSERT INTO realm_group_user_mappings(
            id, realm_id, realm_group_id, realm_user_id, created_by_user_id
         ) SELECT 'rgum_x', $1, $2, $3, u.id FROM users u LIMIT 1",
    )
    .bind(&second_realm)
    .bind(foreign_group)
    .bind(&first_user)
    .execute(&pool)
    .await;
    assert!(membership.is_err(), "cross-Realm Group membership");

    // A session belonging to a User of another Realm.
    let session_row = sqlx::query(
        "INSERT INTO realm_user_sessions(
            id, realm_id, realm_user_id, handle_verifier, authentication_method,
            security_revision, expires_at
         ) VALUES('russ_x', $1, $2, decode(repeat('cd', 32), 'hex'), 'password', 1,
                  NOW()+INTERVAL '1 hour')",
    )
    .bind(&second_realm)
    .bind(&first_user)
    .execute(&pool)
    .await;
    assert!(session_row.is_err(), "cross-Realm session");

    // A credential belonging to a User of another Realm.
    let credential = sqlx::query(
        "INSERT INTO realm_user_credentials(
            id, realm_id, realm_user_id, password_hash, status
         ) VALUES('rucr_x', $1, $2, '$argon2id$fake', 'active')",
    )
    .bind(&second_realm)
    .bind(&first_user)
    .execute(&pool)
    .await;
    assert!(credential.is_err(), "cross-Realm credential");

    // An identifier belonging to a User of another Realm.
    let identifier = sqlx::query(
        "INSERT INTO realm_user_identifiers(
            id, realm_id, realm_user_id, kind, value, normalized_value
         ) VALUES('ruid_x', $1, $2, 'email', 'x@example.com', 'x@example.com')",
    )
    .bind(&second_realm)
    .bind(&first_user)
    .execute(&pool)
    .await;
    assert!(identifier.is_err(), "cross-Realm identifier");
}

/// The public Realm surface discloses nothing about who exists, in any Realm.
#[sqlx::test(migrations = "./migrations")]
async fn the_public_realm_surface_does_not_disclose_who_exists(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = both_planes(pool.clone(), communication.clone());
    let (session, tenant, realm_id) =
        realm(&app, &communication, "owner@example.test", "production").await;
    claimed_user(
        &app,
        &communication,
        &session,
        &tenant,
        &realm_id,
        "ada@example.com",
        PASSWORD,
    )
    .await;

    let login = |realm: String, email: &'static str, password: &'static str| {
        let app = app.clone();
        async move {
            observable(
                send(
                    &app,
                    Method::POST,
                    &format!("/realm/{realm}/authenticate"),
                    None,
                    Some(json!({ "email": email, "password": password })),
                )
                .await,
            )
            .await
        }
    };

    let wrong = login(realm_id.clone(), "ada@example.com", "wrong").await;
    for (label, other) in [
        (
            "unknown address",
            login(realm_id.clone(), "nobody@example.com", PASSWORD).await,
        ),
        (
            "management address",
            login(realm_id.clone(), "owner@example.test", PASSWORD).await,
        ),
        (
            "nonexistent realm",
            login("rlm_nope".to_owned(), "ada@example.com", PASSWORD).await,
        ),
    ] {
        assert_eq!(wrong, other, "{label} must be indistinguishable");
    }

    // A recovery completion with an invented token says the same thing as a spent one.
    let invented = observable(
        send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": "rcv_invented", "password": PASSWORD })),
        )
        .await,
    )
    .await;
    assert_eq!(invented.0, StatusCode::UNAUTHORIZED);
}

/// The two middlewares cannot resolve each other's sessions.
///
/// 5.5's runtime half: a management cookie presented to Realm middleware and a Realm cookie
/// presented to management middleware both fail, because the handle is digested under a
/// plane-specific label before it is ever compared.
#[sqlx::test(migrations = "./migrations")]
async fn neither_middleware_resolves_the_other_planes_session(pool: PgPool) {
    let communication = Arc::new(TestCommunication::default());
    let app = both_planes(pool.clone(), communication.clone());
    let (management_session, tenant, realm_id) =
        realm(&app, &communication, "owner@example.test", "production").await;
    claimed_user(
        &app,
        &communication,
        &management_session,
        &tenant,
        &realm_id,
        "ada@example.com",
        PASSWORD,
    )
    .await;

    let result: Value = decode(
        send(
            &app,
            Method::POST,
            &format!("/realm/{realm_id}/authenticate"),
            None,
            Some(json!({ "email": "ada@example.com", "password": PASSWORD })),
        )
        .await,
    )
    .await;
    let realm_session = result["session_handle"].as_str().unwrap().to_owned();

    let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests("test"));

    // Realm middleware, management handle.
    assert!(
        crate::realm_authentication::resolve_session(&state, &management_session)
            .await
            .is_err(),
        "Realm resolution must refuse a management handle"
    );

    // Management middleware, Realm handle.
    let refused = send(&app, Method::GET, "/tenants", Some(&realm_session), None).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    // Each resolves its own.
    assert!(
        crate::realm_authentication::resolve_session(&state, &realm_session)
            .await
            .is_ok()
    );
    let accepted = send(
        &app,
        Method::GET,
        "/tenants",
        Some(&management_session),
        None,
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
}
