//! Realm authentication: attempts, password verification, sessions, and revocation.
//!
//! This is the application plane's login. It shares its *mechanics* with management authentication
//! — the same throttle policy, the same single-Argon2-verification rule, the same bounded failure —
//! and shares none of its *values*: a different pepper, a different session key, a different cookie,
//! a different attempts table. A management credential cannot verify here and a management session
//! handle digests to a verifier that matches nothing in `realm_user_sessions`.
//!
//! Every rejection is one failure. Unknown address, wrong password, disabled User, a
//! `claim_required` User who has no credential yet, a credential from another Realm, or a throttled
//! attempt all arrive at the same response, because `BoundedLookup` folds them together rather than
//! letting any of them return early.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use crate::contracts::secrets::SecretInput;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::post,
};
use chrono::{DateTime, Utc};

use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        credential::PasswordMechanics,
        identifier::{BoundedLookup, NormalizedIdentifier},
        session_policy::{REALM_COOKIE, SessionPolicy, SessionState},
        throttle::{AttemptBucket, ThrottlePolicy},
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    context::RealmRequestContext,
    domain::new_id,
    error::KernelError,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

/// Realm sessions are shorter-lived than management ones: an application session is exercised by
/// an end user on an unknown device, not by an administrator in a first-party console.
const REALM_SESSION_TTL_SECONDS: u32 = 3_600;

pub(crate) fn public_router() -> Router<AppState> {
    Router::new()
        .route("/realm/{realm_id}/authenticate", post(authenticate))
        .route("/realm/session/logout", post(logout))
}

fn realm_pepper(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .realm_credential_pepper
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Realm credential pepper is unavailable"))
}

fn realm_key(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .realm_session_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Realm session key is unavailable"))
}

fn session_policy() -> SessionPolicy {
    SessionPolicy::realm(REALM_SESSION_TTL_SECONDS).expect("valid realm session policy")
}

fn session_verifier(state: &AppState, handle: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        realm_key(state)?,
        AuthPlane::Application,
        DigestPurpose::Session,
        handle.as_bytes(),
    )
}

fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

pub(crate) fn session_cookie(state: &AppState, handle: &str) -> Result<HeaderValue, KernelError> {
    let cookie = format!(
        "{}={}; {}",
        session_policy().cookie_name,
        handle,
        session_policy().cookie_attributes(!state.security().environment.is_local())
    );
    HeaderValue::from_str(&cookie).map_err(|_| KernelError::Internal)
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AuthenticateRealmRequest)]
struct AuthenticateRequest {
    email: String,
    password: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = RealmAuthenticationResult)]
struct AuthenticationResult {
    realm_id: String,
    realm_user_id: String,
    session_handle: String,
    session_expires_at: String,
}

#[derive(sqlx::FromRow)]
struct CandidateRow {
    realm_user_id: String,
    status: String,
    security_revision: i64,
    password_hash: Option<String>,
}

/// A Realm User whose password has been verified through the shared bounded authentication path.
///
/// The attempt bucket is retained so the caller can clear it only in the transaction that creates
/// the authenticated session. Hosted OAuth login uses the same value rather than maintaining a
/// second password/throttle implementation.
pub(crate) struct VerifiedRealmUser {
    pub(crate) realm_user_id: String,
    pub(crate) security_revision: i64,
    attempt_bucket: AttemptBucket,
}

#[utoipa::path(post, path = "/realm/{realm_id}/authenticate", params(("realm_id" = String, Path)), request_body = AuthenticateRequest,
 responses((status = 200, description = "Realm-only session", body = AuthenticationResult), (status = 401, description = "Invalid credentials", body = crate::contracts::errors::ControlErrorResponse), (status = 429, description = "Too many attempts", body = crate::contracts::errors::ControlErrorResponse)))]
async fn authenticate(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Json(input): Json<AuthenticateRequest>,
) -> Result<(HeaderMap, Json<AuthenticationResult>), KernelError> {
    let admitted = verify_password(&state, &realm_id, &input.email, &input.password.0).await?;

    let mut transaction = state.db().begin().await?;
    let (handle, session_id, expires_at) =
        create_verified_session(&state, &mut transaction, &realm_id, &admitted).await?;

    // Attributed to the Realm User in the application plane. No management identity appears, and
    // the CHECK on `plane_audit_events` would refuse it if one did.
    plane_audit::append(
        &mut transaction,
        AuditActor::realm_session(&admitted.realm_user_id, Some(&session_id), &realm_id),
        AuditEvent::new(
            "realm_user.authenticated",
            AuditTarget::new("realm_user", &admitted.realm_user_id),
        ),
    )
    .await?;
    transaction.commit().await?;

    let mut headers = no_store_headers();
    headers.insert(header::SET_COOKIE, session_cookie(&state, &handle)?);

    Ok((
        headers,
        Json(AuthenticationResult {
            realm_id,
            realm_user_id: admitted.realm_user_id,
            session_handle: handle,
            session_expires_at: expires_at.to_rfc3339(),
        }),
    ))
}

/// Verifies a Realm-local password with the same throttling and non-enumeration behavior used by
/// both ordinary Realm login and hosted OAuth login.
pub(crate) async fn verify_password(
    state: &AppState,
    realm_id: &str,
    email: &str,
    password: &str,
) -> Result<VerifiedRealmUser, KernelError> {
    let normalized = NormalizedIdentifier::parse_email(email)?;

    // Bucketed per Realm as well as per address, so flooding one Realm's login does not lock the
    // same person out of another Realm — or out of the management console.
    let bucket = AttemptBucket::derive(
        realm_key(state)?,
        AuthPlane::Application,
        normalized.normalized(),
        realm_id,
    )?;
    // The attempts table references `realms`, so an attempt row cannot be written for a Realm
    // that does not exist. Resolving first keeps that from surfacing as a foreign-key error, which
    // would make a nonexistent Realm distinguishable from a real one by status code alone. The
    // dominant cost of the request — one Argon2 verification — is paid either way below.
    let realm_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1 AND status='active')")
            .bind(realm_id)
            .fetch_one(state.db())
            .await?;

    let policy = ThrottlePolicy::new(state.security().account_auth_attempts_per_minute, 60)?;
    let within_limit = if realm_exists {
        throttle(state.db(), realm_id, &bucket, policy).await?
    } else {
        true
    };

    // The candidate is looked up whether or not the Realm exists, so a request naming a
    // nonexistent Realm costs the same as one naming a real Realm with no such User.
    let candidate: Option<CandidateRow> = sqlx::query_as(
        "SELECT u.id AS realm_user_id, u.status, u.security_revision, c.password_hash
         FROM realm_user_identifiers i
         JOIN realm_users u ON u.realm_id = i.realm_id AND u.id = i.realm_user_id
         LEFT JOIN realm_user_credentials c
           ON c.realm_id = u.realm_id AND c.realm_user_id = u.id
          AND c.status='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>$3)
         WHERE i.realm_id=$1 AND i.kind='email' AND i.normalized_value=$2 AND u.local_password_allowed AND EXISTS(SELECT 1 FROM realms r WHERE r.id=u.realm_id AND r.local_password_allowed)
           AND i.disabled_at IS NULL",
    )
    .bind(realm_id)
    .bind(normalized.normalized())
    .bind(state.now())
    .fetch_optional(state.db())
    .await?;

    // Exactly one Argon2 verification happens regardless of what was found, including for a
    // `claim_required` User whose `password_hash` is NULL.
    let mechanics = PasswordMechanics::new(
        realm_pepper(state)?,
        state
            .realm_dummy_password_hash()
            .ok_or_else(|| KernelError::configuration("Realm credential pepper is unavailable"))?,
        state.user_auth_argon2(),
    );
    let stored = candidate
        .as_ref()
        .and_then(|row| row.password_hash.as_deref());
    let verified = mechanics.verify_candidate(password, stored).await?;

    let admitted = BoundedLookup::found(candidate)
        .require(realm_exists)
        .require(within_limit)
        .require(verified)
        // `claim_required` is refused here rather than earlier: a migrated User who has never set
        // a credential must be indistinguishable from one who does not exist.
        .require_of(|row: &CandidateRow| row.status == "active")
        .into_result()?;

    Ok(VerifiedRealmUser {
        realm_user_id: admitted.realm_user_id,
        security_revision: admitted.security_revision,
        attempt_bucket: bucket,
    })
}

/// Clears the successful attempt bucket and creates a password-authenticated Realm session in the
/// caller's transaction. Keeping those writes together prevents a successful credential check
/// from clearing throttling if the surrounding authorization interaction rolls back.
pub(crate) async fn create_verified_session(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    admitted: &VerifiedRealmUser,
) -> Result<(String, String, DateTime<Utc>), KernelError> {
    sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
        .bind(realm_id)
        .execute(&mut **transaction)
        .await?;
    let still_valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realm_users u JOIN realms r ON r.id=u.realm_id WHERE u.realm_id=$1 AND u.id=$2 AND u.status='active' AND r.status='active' AND u.local_password_allowed AND r.local_password_allowed AND u.security_revision=$3 AND EXISTS(SELECT 1 FROM realm_user_credentials c WHERE c.realm_id=u.realm_id AND c.realm_user_id=u.id AND c.status='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>$4)))").bind(realm_id).bind(&admitted.realm_user_id).bind(admitted.security_revision).bind(state.now()).fetch_one(&mut **transaction).await?;
    if !still_valid {
        return Err(KernelError::invalid_credentials());
    }
    clear_throttle(transaction, realm_id, &admitted.attempt_bucket).await?;
    let session = create_session(
        state,
        transaction,
        realm_id,
        &admitted.realm_user_id,
        admitted.security_revision,
    )
    .await?;

    sqlx::query(
        "UPDATE realm_user_credentials SET last_used_at=NOW()
         WHERE realm_id=$1 AND realm_user_id=$2 AND status='active'",
    )
    .bind(realm_id)
    .bind(&admitted.realm_user_id)
    .execute(&mut **transaction)
    .await?;
    Ok(session)
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

pub(crate) async fn create_session(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    realm_user_id: &str,
    security_revision: i64,
) -> Result<(String, String, DateTime<Utc>), KernelError> {
    let policy = session_policy();
    let handle = generate_handle(&mut |buf| state.fill_random(buf), policy.handle_prefix)?;
    let verifier = session_verifier(state, &handle)?;
    let session_id = new_id("russ");
    let expires_at = policy.expires_at(state.now());

    sqlx::query(
        "INSERT INTO realm_user_sessions(
            id, realm_id, realm_user_id, handle_verifier, authentication_method,
            security_revision, expires_at
         ) VALUES($1, $2, $3, $4, 'password', $5, $6)",
    )
    .bind(&session_id)
    .bind(realm_id)
    .bind(realm_user_id)
    .bind(verifier)
    .bind(security_revision)
    .bind(expires_at)
    .execute(&mut **transaction)
    .await?;

    Ok((handle, session_id, expires_at))
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: String,
    realm_id: String,
    realm_user_id: String,
    revision: i64,
    security_revision: i64,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    user_security_revision: i64,
    user_status: String,
    realm_status: String,
    credential_live: bool,
}

/// Middleware that resolves a Realm session cookie into a `RealmRequestContext`.
///
/// It cannot resolve a management session: the cookie name differs, and even presented under this
/// name the handle digests under the application plane label to a verifier that matches no row
/// here. The reverse is equally true of `require_management`.
pub(crate) async fn require_realm(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Result<Response, KernelError> {
    let cookie = request
        .headers()
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| {
            cookies.split(';').find_map(|cookie| {
                let (name, value) = cookie.trim().split_once('=')?;
                (name == REALM_COOKIE).then(|| value.to_owned())
            })
        })
        .ok_or_else(KernelError::unauthorized)?;

    let context = resolve_session(&state, &cookie).await?;
    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

/// Resolves a session handle, failing closed on revocation, expiry, a security-revision change, or
/// a lifecycle change.
pub(crate) async fn resolve_session(
    state: &AppState,
    handle: &str,
) -> Result<RealmRequestContext, KernelError> {
    let verifier = session_verifier(state, handle)?;
    let session: Option<SessionRow> = sqlx::query_as(
        "SELECT s.id, s.realm_id, s.realm_user_id, s.revision, s.security_revision,
                s.expires_at, s.revoked_at,
                u.security_revision AS user_security_revision, u.status AS user_status,
                r.status AS realm_status,
                realm_session_method_live(s.id,$2) AS credential_live
         FROM realm_user_sessions s
         JOIN realm_users u ON u.realm_id = s.realm_id AND u.id = s.realm_user_id
         JOIN realms r ON r.id = s.realm_id
         WHERE s.handle_verifier=$1",
    )
    .bind(verifier)
    .bind(state.now())
    .fetch_optional(state.db())
    .await?;
    let session = session.ok_or_else(KernelError::unauthorized)?;

    // The shared mechanic decides liveness, so management and Realm sessions cannot drift apart on
    // what "still valid" means.
    let state_check = SessionState {
        expires_at: session.expires_at,
        revoked_at: session.revoked_at,
        security_revision: session.security_revision,
    };
    if !state_check.is_live(state.now(), session.user_security_revision) {
        return Err(KernelError::unauthorized());
    }
    // A disabled User's sessions are revoked when they are disabled, but a session must not
    // outlive a lifecycle change that some other path made — a migration, an operator's SQL, or a
    // future code path that forgets to sweep. Checked rather than assumed.
    if session.user_status != "active" || !session.credential_live {
        return Err(KernelError::unauthorized());
    }
    // Disabling a Realm ends every session inside it, including ones created before the change.
    if session.realm_status != "active" {
        return Err(KernelError::unauthorized());
    }

    Ok(RealmRequestContext {
        realm_user_id: session.realm_user_id,
        session_id: session.id,
        realm_id: session.realm_id,
        authorization_revision: session.revision,
        session_revision: session.revision,
    })
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RealmLogoutRequest)]
struct LogoutRequest {
    session_handle: SecretInput,
}

#[utoipa::path(post, path = "/realm/session/logout", request_body = LogoutRequest, responses((status = 204, description = "Idempotent Realm session revocation")))]
async fn logout(
    State(state): State<AppState>,
    Json(input): Json<LogoutRequest>,
) -> Result<StatusCode, KernelError> {
    let verifier = session_verifier(&state, &input.session_handle.0)?;
    let mut tx = state.db().begin().await?;
    let source: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id,realm_id,realm_user_id FROM realm_user_sessions WHERE handle_verifier=$1",
    )
    .bind(&verifier)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((id, realm, user)) = source {
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(&realm)
            .execute(&mut *tx)
            .await?;
        let changed=sqlx::query("UPDATE realm_user_sessions SET revoked_at=NOW(),revocation_reason='logout' WHERE realm_id=$1 AND id=$2 AND revoked_at IS NULL").bind(&realm).bind(&id).execute(&mut *tx).await?.rows_affected();
        if changed > 0 {
            plane_audit::append(
                &mut tx,
                AuditActor::realm_session(&user, Some(&id), &realm),
                AuditEvent::new(
                    "realm_session.revoked",
                    AuditTarget::new("realm_user", &user).in_realm(&realm),
                ),
            )
            .await?;
        }
    }
    tx.commit().await?;
    // Idempotent: logging out twice, or with a handle that was never valid, is not an error and
    // does not reveal whether the handle existed.
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Throttling
// ---------------------------------------------------------------------------

/// One literal statement against this plane's own attempts table.
///
/// Per design decision 4 no mechanic takes a runtime table name: the policy and the bucket are
/// shared, the query is not.
async fn throttle(
    db: &sqlx::PgPool,
    realm_id: &str,
    bucket: &AttemptBucket,
    policy: ThrottlePolicy,
) -> Result<bool, KernelError> {
    let allowed: bool = sqlx::query_scalar(
        "INSERT INTO realm_user_auth_attempts(
            realm_id, login_fingerprint, source_fingerprint, window_started_at, attempts,
            blocked_until
         ) VALUES($1, $2, $3, NOW(), 1, NULL)
         ON CONFLICT(realm_id, login_fingerprint, source_fingerprint) DO UPDATE SET
            attempts=CASE
                WHEN realm_user_auth_attempts.window_started_at < NOW()-make_interval(secs=>$5)
                THEN 1 ELSE realm_user_auth_attempts.attempts+1
            END,
            window_started_at=CASE
                WHEN realm_user_auth_attempts.window_started_at < NOW()-make_interval(secs=>$5)
                THEN NOW() ELSE realm_user_auth_attempts.window_started_at
            END,
            blocked_until=CASE
                WHEN realm_user_auth_attempts.window_started_at < NOW()-make_interval(secs=>$5)
                THEN NULL
                WHEN realm_user_auth_attempts.attempts+1 >= $4
                THEN NOW()+make_interval(secs=>$5)
                ELSE realm_user_auth_attempts.blocked_until
            END
         RETURNING blocked_until IS NULL OR blocked_until<=NOW()",
    )
    .bind(realm_id)
    .bind(&bucket.login_fingerprint)
    .bind(&bucket.source_fingerprint)
    .bind(policy.limit)
    .bind(policy.window_seconds)
    .fetch_one(db)
    .await?;
    Ok(allowed)
}

async fn clear_throttle(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    bucket: &AttemptBucket,
) -> Result<(), KernelError> {
    sqlx::query(
        "DELETE FROM realm_user_auth_attempts
         WHERE realm_id=$1 AND login_fingerprint=$2 AND source_fingerprint=$3",
    )
    .bind(realm_id)
    .bind(&bucket.login_fingerprint)
    .bind(&bucket.source_fingerprint)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, Response, StatusCode},
    };
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;
    use url::Url;

    use super::public_router;
    use crate::{
        AppState,
        communication::TestCommunication,
        config::SecurityConfig,
        management_identity::{
            require_management,
            tests::{decode, signup},
        },
    };

    const PASSWORD: &str = "correct horse battery";

    fn realm_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        crate::management_identity::public_router()
            .merge(public_router())
            .merge(crate::realm_identity::public_router())
            .merge(
                crate::realm_identity::router()
                    .merge(crate::tenant_realms::router())
                    .layer(axum::middleware::from_fn_with_state(
                        state.clone(),
                        require_management,
                    )),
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

    /// An owner with a Realm containing one claimed, usable Realm User.
    async fn realm_with_user(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
        slug: &str,
        realm_email: &str,
    ) -> (String, String, String) {
        let verified = signup(app, communication, email).await;
        let session = verified["session_handle"].as_str().unwrap().to_owned();
        let tenant = verified["tenant_id"].as_str().unwrap().to_owned();
        let realm: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                Some(&session),
                Some(json!({
                    "slug": slug,
                    "name": slug
                })),
            )
            .await,
        )
        .await;
        let realm_id = realm["id"].as_str().unwrap().to_owned();

        let user: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/users"),
                Some(&session),
                Some(json!({ "display_name": "Ada", "email": realm_email })),
            )
            .await,
        )
        .await;
        let user_id = user["id"].as_str().unwrap().to_owned();

        send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery"),
            Some(&session),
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
        let claimed = send(
            app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": PASSWORD })),
        )
        .await;
        assert_eq!(claimed.status(), StatusCode::OK);

        (session, realm_id, user_id)
    }

    async fn login(app: &Router, realm_id: &str, email: &str, password: &str) -> Response<Body> {
        send(
            app,
            Method::POST,
            &format!("/realm/{realm_id}/authenticate"),
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_claimed_user_signs_in_and_receives_a_realm_cookie(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (_, realm_id, user_id) = realm_with_user(
            &app,
            &communication,
            "owner@example.test",
            "production",
            "ada@example.com",
        )
        .await;

        let response = login(&app, &realm_id, "ada@example.com", PASSWORD).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            cookie.starts_with("auth360_realm_session="),
            "a Realm login must not set the management cookie: {cookie}"
        );
        assert!(cookie.contains("HttpOnly"));

        let result: Value = decode(response).await;
        assert_eq!(result["realm_user_id"], user_id);
        assert_eq!(result["realm_id"], realm_id);

        let sessions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_sessions WHERE realm_user_id=$1 AND revoked_at IS NULL",
        )
        .bind(&user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(sessions, 1);

        // The event is attributed to the Realm User alone.
        let (plane, actor_user, actor_realm_user): (String, Option<String>, Option<String>) =
            sqlx::query_as(
                "SELECT plane, actor_user_id, actor_realm_user_id FROM plane_audit_events
                 WHERE event_type='realm_user.authenticated'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(plane, "application");
        assert_eq!(actor_user, None);
        assert_eq!(actor_realm_user.as_deref(), Some(user_id.as_str()));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn every_rejection_is_the_same_rejection(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (owner_session, realm_id, user_id) = realm_with_user(
            &app,
            &communication,
            "owner@example.test",
            "production",
            "ada@example.com",
        )
        .await;

        // A second Realm User who has never claimed their account.
        let tenant: String =
            sqlx::query_scalar("SELECT tenant_id FROM tenant_realm_mappings WHERE realm_id=$1")
                .bind(&realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users"),
            Some(&owner_session),
            Some(json!({ "display_name": "Grace", "email": "grace@example.com" })),
        )
        .await;

        let wrong_password =
            observable(login(&app, &realm_id, "ada@example.com", "wrong").await).await;
        let unknown_address =
            observable(login(&app, &realm_id, "nobody@example.com", PASSWORD).await).await;
        let never_claimed =
            observable(login(&app, &realm_id, "grace@example.com", PASSWORD).await).await;
        let unknown_realm =
            observable(login(&app, "rlm_does_not_exist", "ada@example.com", PASSWORD).await).await;
        // The management owner's own credential, presented to the Realm.
        let management_credential =
            observable(login(&app, &realm_id, "owner@example.test", PASSWORD).await).await;

        assert_eq!(wrong_password.0, StatusCode::UNAUTHORIZED);
        for (label, other) in [
            ("unknown address", &unknown_address),
            ("never claimed", &never_claimed),
            ("unknown realm", &unknown_realm),
            ("management credential", &management_credential),
        ] {
            assert_eq!(
                &wrong_password, other,
                "{label} must be indistinguishable from a wrong password"
            );
        }

        // Nothing was admitted by any of them.
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM realm_user_sessions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sessions, 0);
        let _ = user_id;
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn failures_are_throttled_per_realm_and_success_clears_the_bucket(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (_, first_realm, _) = realm_with_user(
            &app,
            &communication,
            "first@example.test",
            "first",
            "ada@example.com",
        )
        .await;
        let (_, second_realm, _) = realm_with_user(
            &app,
            &communication,
            "second@example.test",
            "second",
            "ada@example.com",
        )
        .await;

        // Exhaust the limit in one Realm.
        let limit = SecurityConfig::for_tests("test").account_auth_attempts_per_minute;
        for _ in 0..limit {
            login(&app, &first_realm, "ada@example.com", "wrong").await;
        }
        let blocked = login(&app, &first_realm, "ada@example.com", PASSWORD).await;
        assert_eq!(
            blocked.status(),
            StatusCode::UNAUTHORIZED,
            "a throttled attempt fails even with the right password"
        );

        // The same address in another Realm is untouched: the bucket is per Realm.
        let elsewhere = login(&app, &second_realm, "ada@example.com", PASSWORD).await;
        assert_eq!(elsewhere.status(), StatusCode::OK);

        // And the management plane is untouched too, which is why the tables are separate.
        let management = send(
            &app,
            Method::POST,
            "/authenticate",
            None,
            Some(json!({ "email": "first@example.test", "password": PASSWORD })),
        )
        .await;
        assert_eq!(management.status(), StatusCode::OK);

        // A successful login clears the bucket rather than leaving it to expire.
        sqlx::query("DELETE FROM realm_user_auth_attempts WHERE realm_id=$1")
            .bind(&first_realm)
            .execute(&pool)
            .await
            .unwrap();
        let recovered = login(&app, &first_realm, "ada@example.com", PASSWORD).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM realm_user_auth_attempts WHERE realm_id=$1")
                .bind(&first_realm)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_realm_session_handle_resolves_only_in_its_own_plane_and_realm(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (management_session, realm_id, _) = realm_with_user(
            &app,
            &communication,
            "owner@example.test",
            "production",
            "ada@example.com",
        )
        .await;

        let result: Value = decode(login(&app, &realm_id, "ada@example.com", PASSWORD).await).await;
        let realm_handle = result["session_handle"].as_str().unwrap().to_owned();

        // The Realm handle presented as a management session resolves nothing.
        let as_management = send(&app, Method::GET, "/tenants", Some(&realm_handle), None).await;
        assert_eq!(
            as_management.status(),
            StatusCode::UNAUTHORIZED,
            "a Realm handle must resolve no management session"
        );

        // The management handle resolves no Realm session either. Digested under a different
        // plane label, it matches no row.
        let resolved = crate::realm_authentication::resolve_session(
            &AppState::from_config(pool.clone(), SecurityConfig::for_tests("test")),
            &management_session,
        )
        .await;
        assert!(resolved.is_err());

        // The Realm handle does resolve in its own plane, and carries its own Realm.
        let context = crate::realm_authentication::resolve_session(
            &AppState::from_config(pool.clone(), SecurityConfig::for_tests("test")),
            &realm_handle,
        )
        .await
        .expect("realm session resolves");
        assert_eq!(context.realm_id, realm_id);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_session_dies_with_the_credential_and_the_lifecycle(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (owner_session, realm_id, user_id) = realm_with_user(
            &app,
            &communication,
            "owner@example.test",
            "production",
            "ada@example.com",
        )
        .await;
        let tenant: String =
            sqlx::query_scalar("SELECT tenant_id FROM tenant_realm_mappings WHERE realm_id=$1")
                .bind(&realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();

        let result: Value = decode(login(&app, &realm_id, "ada@example.com", PASSWORD).await).await;
        let handle = result["session_handle"].as_str().unwrap().to_owned();
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests("test"));
        assert!(
            crate::realm_authentication::resolve_session(&state, &handle)
                .await
                .is_ok()
        );

        // Disabling the User ends the session immediately.
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM realm_users WHERE id=$1")
            .bind(&user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}"),
            Some(&owner_session),
            Some(json!({ "expected_revision": revision, "status": "disabled" })),
        )
        .await;
        assert!(
            crate::realm_authentication::resolve_session(&state, &handle)
                .await
                .is_err()
        );

        // Logout is idempotent and reveals nothing about an unknown handle.
        let first = send(
            &app,
            Method::POST,
            "/realm/session/logout",
            None,
            Some(json!({ "session_handle": handle })),
        )
        .await;
        assert_eq!(first.status(), StatusCode::NO_CONTENT);
        let unknown = send(
            &app,
            Method::POST,
            "/realm/session/logout",
            None,
            Some(json!({ "session_handle": "mss_not_a_handle" })),
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::NO_CONTENT);
    }

    /// Every way a session can stop being valid, and every way a sign-in can stop being possible.
    ///
    /// The four lifecycles are independent — Realm User, credential, session, Realm — and each has
    /// to fail closed on its own, because in production they change through different code paths
    /// at different times.
    #[sqlx::test(migrations = "./migrations")]
    async fn each_lifecycle_invalidates_sessions_and_logins_on_its_own(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (owner_session, realm_id, user_id) = realm_with_user(
            &app,
            &communication,
            "owner@example.test",
            "production",
            "ada@example.com",
        )
        .await;
        let tenant: String =
            sqlx::query_scalar("SELECT tenant_id FROM tenant_realm_mappings WHERE realm_id=$1")
                .bind(&realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests("test"));

        let live = |handle: String| {
            let state = state.clone();
            async move {
                crate::realm_authentication::resolve_session(&state, &handle)
                    .await
                    .is_ok()
            }
        };

        // 1. Session lifecycle: an explicit logout.
        let first: Value = decode(login(&app, &realm_id, "ada@example.com", PASSWORD).await).await;
        let handle = first["session_handle"].as_str().unwrap().to_owned();
        assert!(live(handle.clone()).await);
        send(
            &app,
            Method::POST,
            "/realm/session/logout",
            None,
            Some(json!({ "session_handle": handle })),
        )
        .await;
        assert!(!live(handle).await, "a logged-out session must not resolve");

        // 2. Credential lifecycle: recovering the account ends every session it had.
        let second: Value = decode(login(&app, &realm_id, "ada@example.com", PASSWORD).await).await;
        let handle = second["session_handle"].as_str().unwrap().to_owned();
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery"),
            Some(&owner_session),
            None,
        )
        .await;
        let action_url = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.2.contains("/recover"))
            .unwrap()
            .2;
        let token = Url::parse(&action_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
            .unwrap();
        send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": "a different password entirely" })),
        )
        .await;
        assert!(
            !live(handle).await,
            "changing the credential must end the sessions it authorised"
        );
        // The old password stops working with it.
        let stale = login(&app, &realm_id, "ada@example.com", PASSWORD).await;
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

        // 3. Realm User lifecycle: disabling the User.
        let third: Value = decode(
            login(
                &app,
                &realm_id,
                "ada@example.com",
                "a different password entirely",
            )
            .await,
        )
        .await;
        let handle = third["session_handle"].as_str().unwrap().to_owned();
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM realm_users WHERE id=$1")
            .bind(&user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}"),
            Some(&owner_session),
            Some(json!({ "expected_revision": revision, "status": "disabled" })),
        )
        .await;
        assert!(!live(handle).await);
        let refused = login(
            &app,
            &realm_id,
            "ada@example.com",
            "a different password entirely",
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        // Re-enable and sign in again, so the next step starts from a live session.
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM realm_users WHERE id=$1")
            .bind(&user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}"),
            Some(&owner_session),
            Some(json!({ "expected_revision": revision, "status": "active" })),
        )
        .await;
        let fourth: Value = decode(
            login(
                &app,
                &realm_id,
                "ada@example.com",
                "a different password entirely",
            )
            .await,
        )
        .await;
        let handle = fourth["session_handle"].as_str().unwrap().to_owned();
        assert!(live(handle.clone()).await);

        // 4. Realm lifecycle: disabling the Realm ends everything inside it.
        let config_revision: i64 =
            sqlx::query_scalar("SELECT config_revision FROM realms WHERE id=$1")
                .bind(&realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let disabled = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}"),
            Some(&owner_session),
            Some(json!({
                "expected_config_revision": config_revision,
                "status": "disabled"
            })),
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::OK);
        assert!(
            !live(handle).await,
            "disabling a Realm must end the sessions inside it"
        );
        let refused = login(
            &app,
            &realm_id,
            "ada@example.com",
            "a different password entirely",
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    }

    /// A session inside a disabled Realm must not resolve even if nothing swept it, because a
    /// Realm can be disabled by a path that does not know to revoke sessions.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_session_in_a_disabled_realm_fails_closed_without_a_sweep(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (_, realm_id, _) = realm_with_user(
            &app,
            &communication,
            "owner@example.test",
            "production",
            "ada@example.com",
        )
        .await;
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests("test"));

        let result: Value = decode(login(&app, &realm_id, "ada@example.com", PASSWORD).await).await;
        let handle = result["session_handle"].as_str().unwrap().to_owned();

        // Disabled directly, leaving every session row untouched and unrevoked.
        sqlx::query("UPDATE realms SET status='disabled' WHERE id=$1")
            .bind(&realm_id)
            .execute(&pool)
            .await
            .unwrap();
        let unswept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_sessions WHERE realm_id=$1 AND revoked_at IS NULL",
        )
        .bind(&realm_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unswept, 1, "the session row is deliberately left live");

        assert!(
            crate::realm_authentication::resolve_session(&state, &handle)
                .await
                .is_err(),
            "resolution must refuse a disabled Realm on its own"
        );
    }
}
