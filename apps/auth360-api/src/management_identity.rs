//! Management identity plane: User creation, authentication, sessions, and lifecycle.
//!
//! Management Users are global to an Auth360 deployment. They participate in Tenants through
//! `tenant_user_mappings` and administer Realms through management permissions. They are
//! completely separate from Realm Users — no shared table, no shared session store, no
//! conversion between identifiers.
//!
//! This module is not yet routed: the existing `unified_identity` handlers remain authoritative
//! until the cutover at section 12.2 switches the router over. The `allow(dead_code)` on the
//! module is temporary — it must be removed when the router wires this in.
#![allow(dead_code)]

use crate::contracts::secrets::SecretInput;
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::post,
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        credential::PasswordMechanics,
        identifier::NormalizedIdentifier,
        session_policy::SessionPolicy,
        throttle::AttemptBucket,
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    context::ManagementRequestContext,
    domain::{new_id, validate_name},
    error::KernelError,
    password,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

const NO_STORE: &str = "no-store";
const MANAGEMENT_COOKIE: &str = "auth360_management_session";

pub(crate) fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

fn management_pepper(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .account_credential_pepper
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Management credential pepper is unavailable"))
}

pub(crate) fn session_key(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .account_session_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Management session key is unavailable"))
}

fn session_verifier(state: &AppState, handle: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        session_key(state)?,
        AuthPlane::Management,
        DigestPurpose::Session,
        handle.as_bytes(),
    )
}

fn signup_token_verifier(state: &AppState, token: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        session_key(state)?,
        AuthPlane::Management,
        DigestPurpose::SignupToken,
        token.as_bytes(),
    )
}

fn session_policy() -> SessionPolicy {
    SessionPolicy::management(28_800).expect("valid management session policy")
}

// ---------------------------------------------------------------------------
// Public router
// ---------------------------------------------------------------------------

pub(crate) fn public_router() -> Router<AppState> {
    Router::new()
        .route("/signup/start", post(start_signup))
        .route("/signup/resend", post(resend_signup))
        .route("/signup/verify", post(verify_signup))
        .route("/authenticate", post(authenticate))
        .route("/session/resolve", post(resolve_session))
        .route("/session/logout", post(logout))
}

/// Routes available only to an authenticated management User.
///
/// Kept separate from the public login router so the cutover router can put the same live session
/// middleware in front of every state-changing self-service action.
pub(crate) fn self_service_router() -> Router<AppState> {
    Router::new().route("/credentials/rotate", post(rotate_credential))
}

// ---------------------------------------------------------------------------
// Signup
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct StartSignupRequest {
    email: String,
    display_name: String,
    tenant_name: String,
    password: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct SignupSubmission {
    accepted: bool,
}

#[utoipa::path(
    post, path = "/signup/start", operation_id = "management_start_signup", tag = "Management Authentication",
    request_body = StartSignupRequest,
    responses(
        (status = 202, description = "Success", body = SignupSubmission),
        (status = 400, description = "Invalid request", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Invalid or expired credentials", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Capability unavailable", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(())
)]
async fn start_signup(
    State(state): State<AppState>,
    Json(input): Json<StartSignupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<SignupSubmission>), KernelError> {
    let normalized = NormalizedIdentifier::parse_email(&input.email)?;
    let email = normalized.normalized();
    let display_name = validate_name(&input.display_name)?;
    let tenant_name = validate_name(&input.tenant_name)?;
    let password_hash = password::hash(&state, &input.password.0, management_pepper(&state)?)?;

    // Throttle
    let bucket =
        AttemptBucket::derive(session_key(&state)?, AuthPlane::Management, email, "public")?;
    let throttle_allowed = throttle(
        state.db(),
        &bucket,
        state.security().signup_attempts_per_hour,
        3600,
        "user_signup_attempts",
    )
    .await?;
    if !throttle_allowed {
        return Ok((
            StatusCode::ACCEPTED,
            no_store_headers(),
            Json(SignupSubmission { accepted: true }),
        ));
    }

    // Check for existing verified identifier
    let registered: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_identifiers
            WHERE kind='email' AND normalized_value=$1
              AND verified_at IS NOT NULL AND disabled_at IS NULL
         )",
    )
    .bind(email)
    .fetch_one(state.db())
    .await?;

    if !registered {
        let token = generate_handle(&mut |buf| state.fill_random(buf), "vfy")?;
        let token_verifier = signup_token_verifier(&state, &token)?;
        sqlx::query(
            "INSERT INTO pending_user_signups(
                id, normalized_email, email, display_name, tenant_name, password_hash,
                token_verifier, expires_at
             ) VALUES($1,$2,$3,$4,$5,$6,$7,NOW()+make_interval(secs=>$8))
             -- The predicate is required: the uniqueness is a partial index over live rows, so
             -- an unqualified conflict target matches no constraint. A consumed signup is left
             -- alone, which is what keeps a completed signup from being reopened.
             ON CONFLICT(normalized_email) WHERE consumed_at IS NULL DO UPDATE SET
                display_name=EXCLUDED.display_name,
                tenant_name=EXCLUDED.tenant_name,
                password_hash=EXCLUDED.password_hash,
                token_verifier=EXCLUDED.token_verifier,
                expires_at=EXCLUDED.expires_at,
                consumed_at=NULL, updated_at=NOW()",
        )
        .bind(new_id("pus"))
        .bind(email)
        .bind(email)
        .bind(display_name)
        .bind(tenant_name)
        .bind(password_hash)
        .bind(token_verifier)
        .bind(
            i32::try_from(state.security().signup_verification_ttl_seconds)
                .map_err(|_| KernelError::Internal)?,
        )
        .execute(state.db())
        .await
        .map_err(|error| KernelError::from_write(error, "signup is already pending"))?;

        // Send verification
        let mut url = state
            .security()
            .public_ui_origin
            .clone()
            .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
        url.set_path("/signup");
        url.query_pairs_mut().append_pair("token", &token);
        state
            .communication()
            .send(&crate::communication::Communication {
                kind: crate::communication::CommunicationKind::VerifySignup,
                recipient: email.to_owned(),
                action_url: url.into(),
            })?;
    }

    Ok((
        StatusCode::ACCEPTED,
        no_store_headers(),
        Json(SignupSubmission { accepted: true }),
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct ResendSignupRequest {
    email: String,
}

#[utoipa::path(
    post, path = "/signup/resend", operation_id = "management_resend_signup", tag = "Management Authentication",
    request_body = ResendSignupRequest,
    responses(
        (status = 202, description = "Success", body = SignupSubmission),
        (status = 400, description = "Invalid request", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Invalid or expired credentials", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Capability unavailable", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(())
)]
async fn resend_signup(
    State(state): State<AppState>,
    Json(input): Json<ResendSignupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<SignupSubmission>), KernelError> {
    let normalized = NormalizedIdentifier::parse_email(&input.email)?;
    let email = normalized.normalized();

    let bucket =
        AttemptBucket::derive(session_key(&state)?, AuthPlane::Management, email, "public")?;
    let throttle_allowed = throttle(
        state.db(),
        &bucket,
        state.security().signup_attempts_per_hour,
        3600,
        "user_signup_attempts",
    )
    .await?;
    if !throttle_allowed {
        return Ok((
            StatusCode::ACCEPTED,
            no_store_headers(),
            Json(SignupSubmission { accepted: true }),
        ));
    }

    let token = generate_handle(&mut |buf| state.fill_random(buf), "vfy")?;
    let verifier = signup_token_verifier(&state, &token)?;
    let updated: Option<String> = sqlx::query_scalar(
        "UPDATE pending_user_signups SET
            token_verifier=$2, expires_at=NOW()+make_interval(secs=>$3),
            updated_at=NOW()
         WHERE normalized_email=$1 AND consumed_at IS NULL
           AND NOT EXISTS(
             SELECT 1 FROM user_identifiers
             WHERE normalized_value=$1 AND verified_at IS NOT NULL AND disabled_at IS NULL
           )
         RETURNING normalized_email",
    )
    .bind(email)
    .bind(verifier)
    .bind(
        i32::try_from(state.security().signup_verification_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .fetch_optional(state.db())
    .await?;

    if updated.is_some() {
        let mut url = state
            .security()
            .public_ui_origin
            .clone()
            .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
        url.set_path("/signup");
        url.query_pairs_mut().append_pair("token", &token);
        state
            .communication()
            .send(&crate::communication::Communication {
                kind: crate::communication::CommunicationKind::VerifySignup,
                recipient: email.to_owned(),
                action_url: url.into(),
            })?;
    }

    Ok((
        StatusCode::ACCEPTED,
        no_store_headers(),
        Json(SignupSubmission { accepted: true }),
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct VerifySignupRequest {
    token: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct SignupVerification {
    user_id: String,
    tenant_id: String,
    session_handle: String,
    session_expires_at: String,
}

#[utoipa::path(
    post, path = "/signup/verify", operation_id = "management_verify_signup", tag = "Management Authentication",
    request_body = VerifySignupRequest,
    responses(
        (status = 200, description = "Success", body = SignupVerification),
        (status = 400, description = "Invalid request", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Invalid or expired credentials", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Capability unavailable", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(())
)]
async fn verify_signup(
    State(state): State<AppState>,
    Json(input): Json<VerifySignupRequest>,
) -> Result<(HeaderMap, Json<SignupVerification>), KernelError> {
    if input.token.0.len() > 512 {
        return Err(KernelError::invalid_credentials());
    }
    let verifier = signup_token_verifier(&state, &input.token.0)?;

    let mut transaction = state.db().begin().await?;
    let pending: Option<PendingSignupRow> = sqlx::query_as(
        "SELECT id, normalized_email, display_name, tenant_name, password_hash
         FROM pending_user_signups
         WHERE token_verifier=$1 AND consumed_at IS NULL AND expires_at>NOW()
         FOR UPDATE",
    )
    .bind(verifier)
    .fetch_optional(&mut *transaction)
    .await?;
    let pending = pending.ok_or_else(KernelError::invalid_credentials)?;

    // Check the email is not already claimed
    let claimed: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_identifiers
            WHERE kind='email' AND normalized_value=$1
              AND verified_at IS NOT NULL AND disabled_at IS NULL
         )",
    )
    .bind(&pending.normalized_email)
    .fetch_one(&mut *transaction)
    .await?;
    if claimed {
        return Err(KernelError::invalid_credentials());
    }

    // Create User
    let user_id = new_id("usr");
    sqlx::query("INSERT INTO users(id, display_name, status) VALUES($1, $2, 'active')")
        .bind(&user_id)
        .bind(&pending.display_name)
        .execute(&mut *transaction)
        .await?;

    // Create verified identifier
    sqlx::query(
        "INSERT INTO user_identifiers(
            id, user_id, kind, value, normalized_value, is_primary, verified_at
         ) VALUES($1, $2, 'email', $3, $4, TRUE, NOW())",
    )
    .bind(new_id("uid"))
    .bind(&user_id)
    .bind(&pending.normalized_email)
    .bind(&pending.normalized_email)
    .execute(&mut *transaction)
    .await?;

    // Create credential
    sqlx::query(
        "INSERT INTO user_credentials(id, user_id, password_hash, status)
         VALUES($1, $2, $3, 'active')",
    )
    .bind(new_id("ucr"))
    .bind(&user_id)
    .bind(&pending.password_hash)
    .execute(&mut *transaction)
    .await?;

    let tenant_id = create_federated_tenant(
        &mut transaction,
        &user_id,
        &pending.display_name,
        &pending.tenant_name,
    )
    .await?;

    // Any Tenant that invited this address before it existed now has a verified owner for it.
    // Activated in the same transaction, so a User never finishes signup holding only some of
    // the memberships they were invited to.
    crate::tenant_onboarding::activate_verified_invitations(
        &mut transaction,
        &user_id,
        &pending.display_name,
        &pending.normalized_email,
    )
    .await?;

    // Consume the signup
    sqlx::query("UPDATE pending_user_signups SET consumed_at=NOW(), updated_at=NOW() WHERE id=$1")
        .bind(&pending.id)
        .execute(&mut *transaction)
        .await?;

    // Create session
    let (session_handle, session_id, expires_at) =
        create_session(&state, &mut transaction, &user_id, "password", None).await?;

    // Audit evidence, written in the same transaction as the mutation it records, so a rolled
    // back signup leaves no event behind. Attributed to the management plane only: signup creates
    // no Realm identity, so there is nothing in the application plane to attribute.
    plane_audit::append(
        &mut transaction,
        AuditActor::management_session(&user_id, Some(&session_id), Some(&tenant_id)),
        AuditEvent::new(
            "tenant.signup_completed",
            AuditTarget::new("tenant", &tenant_id),
        ),
    )
    .await?;

    transaction.commit().await?;

    let mut headers = no_store_headers();
    let cookie = format!(
        "{}={}; {}",
        session_policy().cookie_name,
        session_handle,
        session_policy().cookie_attributes(!state.security().environment.is_local())
    );
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| KernelError::Internal)?,
    );

    Ok((
        headers,
        Json(SignupVerification {
            user_id,
            tenant_id,
            session_handle,
            session_expires_at: expires_at.to_rfc3339(),
        }),
    ))
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct AuthenticateRequest {
    email: String,
    password: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct AuthenticationResult {
    user_id: String,
    session_handle: String,
    session_expires_at: String,
}

#[utoipa::path(
    post, path = "/authenticate", operation_id = "management_authenticate", tag = "Management Authentication",
    request_body = AuthenticateRequest,
    responses(
        (status = 200, description = "Success", body = AuthenticationResult),
        (status = 400, description = "Invalid request", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Invalid or expired credentials", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Capability unavailable", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(())
)]
async fn authenticate(
    State(state): State<AppState>,
    Json(input): Json<AuthenticateRequest>,
) -> Result<(HeaderMap, Json<AuthenticationResult>), KernelError> {
    let normalized = NormalizedIdentifier::parse_email(&input.email)?;
    let email = normalized.normalized();

    // Throttle
    let bucket =
        AttemptBucket::derive(session_key(&state)?, AuthPlane::Management, email, "public")?;
    let throttle_allowed = throttle(
        state.db(),
        &bucket,
        state.security().account_auth_attempts_per_minute,
        60,
        "user_auth_attempts",
    )
    .await?;

    // Look up User
    let user: Option<AuthUserRow> = sqlx::query_as(
        "SELECT u.id, u.status, u.revision, u.security_revision
         FROM user_identifiers ui
         JOIN users u ON u.id = ui.user_id
         WHERE ui.kind='email' AND ui.normalized_value=$1 AND u.local_password_allowed
           AND ui.verified_at IS NOT NULL AND ui.disabled_at IS NULL",
    )
    .bind(email)
    .fetch_optional(state.db())
    .await?;

    let user = match user {
        Some(u) if u.status == "active" => u,
        _ => {
            // Dummy verification to prevent timing oracle
            let pepper = management_pepper(&state)?;
            let dummy = state.account_dummy_password_hash().unwrap_or("");
            let mechanics = PasswordMechanics::new(pepper, dummy, state.user_auth_argon2());
            let _ = mechanics.verify_candidate(&input.password.0, None).await;
            return Err(KernelError::invalid_credentials());
        }
    };

    // Get credential
    let credential: Option<(String, bool)> = sqlx::query_as(
        "SELECT password_hash, rotation_required FROM user_credentials
         WHERE user_id=$1 AND status='active' AND revoked_at IS NULL",
    )
    .bind(&user.id)
    .fetch_optional(state.db())
    .await?;

    let pepper = management_pepper(&state)?;
    let dummy = state.account_dummy_password_hash().unwrap_or("");
    let mechanics = PasswordMechanics::new(pepper, dummy, state.user_auth_argon2());
    let stored_hash = credential.as_ref().map(|(hash, _)| hash.as_str());
    let verified = mechanics
        .verify_candidate(&input.password.0, stored_hash)
        .await?;

    if !verified || !throttle_allowed {
        return Err(KernelError::invalid_credentials());
    }

    // Clear throttle on success
    clear_throttle(state.db(), &bucket, "user_auth_attempts").await?;

    // Create session
    let mut transaction = state.db().begin().await?;
    let authentication_method = if credential
        .as_ref()
        .is_some_and(|(_, rotation_required)| *rotation_required)
    {
        "bootstrap"
    } else {
        "password"
    };
    let (session_handle, _session_id, expires_at) = create_session(
        &state,
        &mut transaction,
        &user.id,
        authentication_method,
        None,
    )
    .await?;
    transaction.commit().await?;

    let mut headers = no_store_headers();
    let cookie = format!(
        "{}={}; {}",
        session_policy().cookie_name,
        session_handle,
        session_policy().cookie_attributes(!state.security().environment.is_local())
    );
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| KernelError::Internal)?,
    );

    Ok((
        headers,
        Json(AuthenticationResult {
            user_id: user.id,
            session_handle,
            session_expires_at: expires_at.to_rfc3339(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct RotateCredentialRequest {
    password: SecretInput,
}

/// Replaces the active management credential and clears the bootstrap restriction.
///
/// The caller's own session is revoked as part of the same transaction, which prevents an old
/// bootstrap cookie from becoming an unrestricted session after a password change. The caller
/// signs in again with the new password to receive a fresh, ordinary session.
#[utoipa::path(post, path = "/credentials/rotate", operation_id = "management_identity_rotate_credential", request_body = RotateCredentialRequest, responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn rotate_credential(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Json(input): Json<RotateCredentialRequest>,
) -> Result<(StatusCode, HeaderMap), KernelError> {
    let password_hash = password::hash(&state, &input.password.0, management_pepper(&state)?)?;
    let mut transaction = state.db().begin().await?;
    let allowed: bool =
        sqlx::query_scalar("SELECT local_password_allowed FROM users WHERE id=$1 FOR UPDATE")
            .bind(&context.user_id)
            .fetch_one(&mut *transaction)
            .await?;
    if !allowed {
        return Err(KernelError::forbidden());
    }
    let active: Option<String> = sqlx::query_scalar(
        "SELECT id FROM user_credentials
         WHERE user_id=$1 AND status='active' AND revoked_at IS NULL
         FOR UPDATE",
    )
    .bind(&context.user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let active = active.ok_or_else(KernelError::unauthorized)?;
    sqlx::query(
        "UPDATE user_credentials
         SET status='revoked', revoked_at=NOW(), updated_at=NOW()
         WHERE id=$1",
    )
    .bind(active)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO user_credentials(id, user_id, password_hash, status, rotation_required)
         VALUES($1, $2, $3, 'active', FALSE)",
    )
    .bind(new_id("ucr"))
    .bind(&context.user_id)
    .bind(password_hash)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE users SET security_revision=security_revision+1, updated_at=NOW() WHERE id=$1",
    )
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE user_sessions
         SET revoked_at=NOW(), revocation_reason='credential_change'
         WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::NO_CONTENT, no_store_headers()))
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

pub(crate) async fn create_session(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    authentication_method: &str,
    selected_tenant_id: Option<&str>,
) -> Result<(String, String, DateTime<Utc>), KernelError> {
    let handle = generate_handle(&mut |buf| state.fill_random(buf), "mss")?;
    let handle_verifier = session_verifier(state, &handle)?;
    let csrf_verifier = keyed_digest(
        session_key(state)?,
        AuthPlane::Management,
        DigestPurpose::CsrfToken,
        handle.as_bytes(),
    )?;
    let session_id = new_id("uss");
    let expires_at = session_policy().expires_at(state.now());

    sqlx::query(
        "INSERT INTO user_sessions(
            id, user_id, handle_verifier, csrf_verifier, authentication_method,
            security_revision, authorization_revision, selected_tenant_id, expires_at
         ) VALUES($1, $2, $3, $4, $5,
                  (SELECT security_revision FROM users WHERE id=$2),
                  1, $6, $7)",
    )
    .bind(&session_id)
    .bind(user_id)
    .bind(handle_verifier)
    .bind(csrf_verifier)
    .bind(authentication_method)
    .bind(selected_tenant_id)
    .bind(expires_at)
    .execute(&mut **transaction)
    .await?;

    Ok((handle, session_id, expires_at))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct ResolveSessionRequest {
    session_handle: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct ManagementSessionContext {
    user_id: String,
    session_id: String,
    /// Display-safe identity for the signed-in management User, so a console can name who it is
    /// acting as without a second round trip. `identifier` is the primary verified email; it is
    /// absent only if none is currently primary and verified.
    display_name: String,
    identifier: Option<String>,
    selected_tenant: Option<TenantContext>,
    authorization_revision: i64,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct TenantContext {
    mapping_id: String,
    tenant_id: String,
    display_name: String,
    membership_role: String,
}

#[utoipa::path(
    post, path = "/session/resolve", operation_id = "management_resolve_session", tag = "Management Authentication",
    request_body = ResolveSessionRequest,
    responses(
        (status = 200, description = "Success", body = ManagementSessionContext),
        (status = 400, description = "Invalid request", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Invalid or expired credentials", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Capability unavailable", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(())
)]
async fn resolve_session(
    State(state): State<AppState>,
    Json(input): Json<ResolveSessionRequest>,
) -> Result<Json<ManagementSessionContext>, KernelError> {
    let handle = &input.session_handle.0;
    let verifier = session_verifier(&state, handle)?;

    let session: Option<SessionRow> = sqlx::query_as(
        "SELECT s.id, s.user_id, s.selected_tenant_id, s.security_revision, s.authorization_revision,
                s.expires_at, s.revoked_at
         FROM user_sessions s
         WHERE s.handle_verifier=$1",
    )
    .bind(verifier)
    .fetch_optional(state.db())
    .await?;

    let session = session.ok_or_else(KernelError::unauthorized)?;

    if !session_is_live(&state, &session).await? {
        return Err(KernelError::unauthorized());
    }

    // Display-safe identity for the signed-in User. The identifier is the primary *verified*
    // email only: an unverified or disabled row must never be presented as who someone is.
    let display_name: String = sqlx::query_scalar("SELECT display_name FROM users WHERE id=$1")
        .bind(&session.user_id)
        .fetch_one(state.db())
        .await?;
    let identifier: Option<String> = sqlx::query_scalar(
        "SELECT value FROM user_identifiers
         WHERE user_id=$1 AND kind='email' AND is_primary AND verified_at IS NOT NULL
           AND disabled_at IS NULL",
    )
    .bind(&session.user_id)
    .fetch_optional(state.db())
    .await?;

    // Get selected Tenant context if any
    let selected_tenant: Option<TenantContextRow> = if let Some(tid) = &session.selected_tenant_id {
        sqlx::query_as(
            "SELECT tum.id, tum.tenant_id, tum.display_name, tum.membership_role, tum.status
             FROM tenant_user_mappings tum
             WHERE tum.tenant_id=$1 AND tum.user_id=$2 AND tum.status='active'",
        )
        .bind(tid)
        .bind(&session.user_id)
        .fetch_optional(state.db())
        .await?
    } else {
        None
    };

    Ok(Json(ManagementSessionContext {
        user_id: session.user_id,
        session_id: session.id,
        display_name,
        identifier,
        selected_tenant: selected_tenant.map(|t| TenantContext {
            mapping_id: t.id,
            tenant_id: t.tenant_id,
            display_name: t.display_name,
            membership_role: t.membership_role,
        }),
        authorization_revision: session.authorization_revision,
    }))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct LogoutRequest {
    session_handle: SecretInput,
}

#[utoipa::path(
    post, path = "/session/logout", operation_id = "management_logout", tag = "Management Authentication",
    request_body = LogoutRequest,
    responses(
        (status = 204, description = "Success"),
        (status = 400, description = "Invalid request", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Invalid or expired credentials", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Capability unavailable", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(())
)]
async fn logout(
    State(state): State<AppState>,
    Json(input): Json<LogoutRequest>,
) -> Result<StatusCode, KernelError> {
    let handle = &input.session_handle.0;
    let verifier = session_verifier(&state, handle)?;
    sqlx::query(
        "UPDATE user_sessions SET revoked_at=NOW(), revocation_reason='logout'
         WHERE handle_verifier=$1 AND revoked_at IS NULL",
    )
    .bind(verifier)
    .execute(state.db())
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

/// Middleware that resolves a management session cookie into a `ManagementRequestContext`.
pub(crate) async fn require_management(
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
                if name == MANAGEMENT_COOKIE {
                    Some(value.to_owned())
                } else {
                    None
                }
            })
        })
        .ok_or_else(KernelError::unauthorized)?;

    let verifier = session_verifier(&state, &cookie)?;
    let session: Option<SessionRow> = sqlx::query_as(
        "SELECT s.id, s.user_id, s.selected_tenant_id, s.security_revision, s.authorization_revision,
                s.expires_at, s.revoked_at
         FROM user_sessions s
         WHERE s.handle_verifier=$1",
    )
    .bind(verifier)
    .fetch_optional(state.db())
    .await?;

    let session = session.ok_or_else(KernelError::unauthorized)?;

    if !session_is_live(&state, &session).await? {
        return Err(KernelError::unauthorized());
    }

    let rotation_required: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_credentials
             WHERE user_id=$1 AND status='active' AND revoked_at IS NULL AND rotation_required
         )",
    )
    .bind(&session.user_id)
    .fetch_one(state.db())
    .await?;
    if rotation_required
        && !(request.method() == axum::http::Method::POST
            && request.uri().path().ends_with("/credentials/rotate"))
    {
        return Err(KernelError::forbidden());
    }

    let context = ManagementRequestContext {
        user_id: session.user_id,
        session_id: session.id,
        selected_tenant_id: session.selected_tenant_id,
        selected_tenant_mapping_id: None, // Resolved on demand
        authorization_revision: session.authorization_revision,
        session_revision: 1,
    };

    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

/// Both management session entry points enforce the same current lifecycle and revision.
async fn session_is_live(state: &AppState, session: &SessionRow) -> Result<bool, KernelError> {
    let method_live: bool = sqlx::query_scalar("SELECT management_session_method_live($1,$2)")
        .bind(&session.id)
        .bind(state.now())
        .fetch_one(state.db())
        .await?;
    if !method_live {
        return Ok(false);
    }

    let current: Option<(String, i64)> =
        sqlx::query_as("SELECT status,security_revision FROM users WHERE id=$1")
            .bind(&session.user_id)
            .fetch_optional(state.db())
            .await?;
    Ok(current.is_some_and(|(status, revision)| {
        status == "active"
            && crate::auth_mechanics::session_policy::SessionState {
                expires_at: session.expires_at,
                revoked_at: session.revoked_at,
                security_revision: session.security_revision,
            }
            .is_live(state.now(), revision)
    }))
}

// ---------------------------------------------------------------------------
// Throttling
// ---------------------------------------------------------------------------

async fn throttle(
    db: &PgPool,
    bucket: &AttemptBucket,
    limit: u32,
    window_seconds: u32,
    table: &str,
) -> Result<bool, KernelError> {
    let query = format!(
        "INSERT INTO {table}(
            login_fingerprint, source_fingerprint, window_started_at, attempts, blocked_until
         ) VALUES($1,$2,NOW(),1,NULL)
         ON CONFLICT(login_fingerprint,source_fingerprint) DO UPDATE SET
            attempts=CASE
                WHEN {table}.window_started_at < NOW()-make_interval(secs=>$4) THEN 1
                ELSE {table}.attempts+1
            END,
            window_started_at=CASE
                WHEN {table}.window_started_at < NOW()-make_interval(secs=>$4) THEN NOW()
                ELSE {table}.window_started_at
            END,
            blocked_until=CASE
                WHEN {table}.window_started_at < NOW()-make_interval(secs=>$4) THEN NULL
                WHEN {table}.attempts+1 >= $3 THEN NOW()+make_interval(secs=>$4)
                ELSE {table}.blocked_until
            END
         RETURNING blocked_until IS NULL OR blocked_until<=NOW()"
    );
    sqlx::query_scalar(&query)
        .bind(&bucket.login_fingerprint)
        .bind(&bucket.source_fingerprint)
        .bind(i32::try_from(limit).map_err(|_| KernelError::Internal)?)
        .bind(i32::try_from(window_seconds).map_err(|_| KernelError::Internal)?)
        .fetch_one(db)
        .await
        .map_err(Into::into)
}

async fn clear_throttle(
    db: &PgPool,
    bucket: &AttemptBucket,
    table: &str,
) -> Result<(), KernelError> {
    let query = format!("DELETE FROM {table} WHERE login_fingerprint=$1 AND source_fingerprint=$2");
    sqlx::query(&query)
        .bind(&bucket.login_fingerprint)
        .bind(&bucket.source_fingerprint)
        .execute(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Row types
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct AuthUserRow {
    id: String,
    status: String,
    revision: i64,
    security_revision: i64,
}

#[derive(sqlx::FromRow)]
struct PendingSignupRow {
    id: String,
    normalized_email: String,
    display_name: String,
    tenant_name: String,
    password_hash: String,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: String,
    user_id: String,
    selected_tenant_id: Option<String>,
    security_revision: i64,
    authorization_revision: i64,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct TenantContextRow {
    id: String,
    tenant_id: String,
    display_name: String,
    membership_role: String,
    #[allow(dead_code)]
    status: String,
}

/// Derives the globally unique slug for a new Tenant.
///
/// `tenants.slug` is unique across the deployment, but a Tenant name is chosen by a customer who
/// cannot see the other names in use — two of them picking "Acme" is ordinary, not an error. The
/// identifier suffix makes the result unique by construction, so signup needs no availability
/// lookup and cannot lose a race between two concurrent signups of the same name.
fn slugify(name: &str, tenant_id: &str) -> String {
    let mut base = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    let base = base.trim_matches('-');
    // A name of nothing but punctuation slugifies to an empty string, which would leave the slug
    // starting with the separator and failing its CHECK.
    let base = if base.is_empty() { "tenant" } else { base };
    // The suffix is the identifier's random tail, which is what carries the uniqueness.
    let suffix: String = tenant_id
        .rsplit('_')
        .next()
        .unwrap_or(tenant_id)
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(10)
        .collect::<String>()
        .to_ascii_lowercase();
    let base: String = base.chars().take(50).collect();
    format!("{}-{suffix}", base.trim_end_matches('-'))
}

/// Shared verified-onboarding Tenant creation; federation grants only explicitly requested new-Tenant authority.
pub(crate) async fn create_federated_tenant(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    display_name: &str,
    tenant_name: &str,
) -> Result<String, KernelError> {
    // Create Tenant
    let tenant_id = new_id("tnt");
    let tenant_slug = slugify(tenant_name, &tenant_id);
    sqlx::query("INSERT INTO tenants(id, name, slug, status) VALUES($1, $2, $3, 'active')")
        .bind(&tenant_id)
        .bind(tenant_name)
        .bind(&tenant_slug)
        .execute(&mut **transaction)
        .await?;

    // Create Tenant User mapping
    sqlx::query(
        "INSERT INTO tenant_user_mappings(
            id, tenant_id, user_id, display_name, membership_role, status
         ) VALUES($1, $2, $3, $4, 'owner', 'active')",
    )
    .bind(new_id("tum"))
    .bind(&tenant_id)
    .bind(user_id)
    .bind(display_name)
    .execute(&mut **transaction)
    .await?;

    // Give the founding User owner authority over everything in the new Tenant. The built-in set
    // uses `all_of_kind` selectors so Realms, Clients, and Groups created later are covered
    // without re-granting; a Tenant created here would otherwise have nothing for a Tenant-scoped
    // role to target.
    let resource_set_id = new_id("rst");
    sqlx::query(
        "INSERT INTO resource_sets(id, tenant_id, name, description, built_in)
         VALUES($1, $2, 'Entire tenant',
                'Every realm, client, and group in this tenant, including ones created later.',
                TRUE)",
    )
    .bind(&resource_set_id)
    .bind(&tenant_id)
    .execute(&mut **transaction)
    .await?;
    for kind in ["tenant", "realm", "client", "group"] {
        sqlx::query(
            "INSERT INTO resource_set_resource_mappings(
                id, resource_set_id, tenant_id, resource_kind, selector
             ) VALUES($1, $2, $3, $4, 'all_of_kind')",
        )
        .bind(new_id("rsm"))
        .bind(&resource_set_id)
        .bind(&tenant_id)
        .bind(kind)
        .execute(&mut **transaction)
        .await?;
    }
    sqlx::query(
        "INSERT INTO user_role_mappings(
            id, user_id, role_id, platform_scoped, tenant_id, resource_set_id, created_by_user_id
         ) VALUES($1, $2, 'rol_builtin_tenant_owner', FALSE, $3, $4, $2)",
    )
    .bind(new_id("urm"))
    .bind(user_id)
    .bind(&tenant_id)
    .bind(&resource_set_id)
    .execute(&mut **transaction)
    .await?;

    Ok(tenant_id)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, Response, StatusCode, header},
        middleware::from_fn_with_state,
        routing::post,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;
    use url::Url;

    use super::{public_router, require_management, self_service_router};
    use crate::{AppState, communication::TestCommunication, config::SecurityConfig, password};

    const PASSWORD: &str = "correct horse battery";

    /// The management plane router alone. `app()` still serves `unified_identity`, so these
    /// handlers are only reachable this way until the cutover at 12.2.
    pub(crate) fn management_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router().with_state(state)
    }

    pub(crate) async fn send(app: &Router, uri: &str, body: Value) -> Response<Body> {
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

    async fn send_with_cookie(
        app: &Router,
        uri: &str,
        cookie: &str,
        body: Value,
    ) -> Response<Body> {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn session_cookie(response: &Response<Body>) -> String {
        response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .expect("authentication response has a session cookie")
            .to_owned()
    }

    pub(crate) async fn decode<T: DeserializeOwned>(response: Response<Body>) -> T {
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Runs a full managed signup and returns the verification payload.
    pub(crate) async fn signup(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
    ) -> Value {
        let response = send(
            app,
            "/signup/start",
            json!({
                "email": email,
                "display_name": "Owner",
                "tenant_name": format!("Space {email}"),
                "password": PASSWORD
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let action_url = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.0 == "verify_signup")
            .expect("verification message")
            .2;
        let token = Url::parse(&action_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
            .expect("token");

        let response = send(app, "/signup/verify", json!({ "token": token })).await;
        assert_eq!(response.status(), StatusCode::OK);
        decode(response).await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn managed_signup_grants_built_in_owner_authority_over_the_whole_tenant(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "owner@example.test").await;
        let user_id = verified["user_id"].as_str().unwrap();
        let tenant_id = verified["tenant_id"].as_str().unwrap();

        let (role_id, resource_set_id, platform_scoped): (String, String, bool) = sqlx::query_as(
            "SELECT role_id, resource_set_id, platform_scoped FROM user_role_mappings
             WHERE user_id=$1 AND tenant_id=$2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("exactly one owner role mapping");
        assert_eq!(role_id, "rol_builtin_tenant_owner");
        assert!(!platform_scoped, "a Tenant owner is not platform-scoped");

        // The set must cover resources created later, or the owner loses authority over its own
        // first Realm the moment it creates one.
        let selectors: Vec<(String, String)> = sqlx::query_as(
            "SELECT resource_kind, selector FROM resource_set_resource_mappings
             WHERE resource_set_id=$1 ORDER BY resource_kind",
        )
        .bind(&resource_set_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            selectors,
            vec![
                ("client".to_owned(), "all_of_kind".to_owned()),
                ("group".to_owned(), "all_of_kind".to_owned()),
                ("realm".to_owned(), "all_of_kind".to_owned()),
                ("tenant".to_owned(), "all_of_kind".to_owned()),
            ]
        );

        let built_in: bool = sqlx::query_scalar("SELECT built_in FROM resource_sets WHERE id=$1")
            .bind(&resource_set_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(built_in, "the Tenant-wide set is not Tenant-editable");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn resolved_session_names_the_signed_in_user(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "owner@example.test").await;
        let handle = verified["session_handle"].as_str().unwrap();

        let resolved: Value = decode(
            send(
                &app,
                "/session/resolve",
                json!({ "session_handle": handle }),
            )
            .await,
        )
        .await;

        // A console has to be able to say who it is acting as without a second round trip.
        assert_eq!(resolved["display_name"], "Owner");
        assert_eq!(resolved["identifier"], "owner@example.test");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn management_session_rechecks_disabled_user_even_without_revision_change(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "lifecycle@example.test").await;
        sqlx::query("UPDATE users SET status='disabled',disabled_at=NOW() WHERE id=$1")
            .bind(verified["user_id"].as_str().unwrap())
            .execute(&pool)
            .await
            .unwrap();
        let response = send(
            &app,
            "/session/resolve",
            json!({"session_handle":verified["session_handle"]}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn resolved_session_omits_an_unverified_identifier(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "owner@example.test").await;
        let handle = verified["session_handle"].as_str().unwrap();
        let user_id = verified["user_id"].as_str().unwrap();

        // An address that is no longer verified must never be presented as who someone is.
        sqlx::query("UPDATE user_identifiers SET verified_at=NULL WHERE user_id=$1")
            .bind(user_id)
            .execute(&pool)
            .await
            .unwrap();

        let resolved: Value = decode(
            send(
                &app,
                "/session/resolve",
                json!({ "session_handle": handle }),
            )
            .await,
        )
        .await;

        assert!(resolved["identifier"].is_null());
        // The session itself is still valid, and the User still has a name to show.
        assert_eq!(resolved["display_name"], "Owner");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn managed_signup_creates_no_realm_identity(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        signup(&app, &communication, "owner@example.test").await;

        // The whole point of the two-plane split: signing up for the console is not an
        // application identity anywhere.
        for table in [
            "realm_users",
            "realm_user_identifiers",
            "realm_user_credentials",
        ] {
            assert_eq!(
                count(&pool, table).await,
                0,
                "{table} must stay empty after a management signup"
            );
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn bootstrap_credential_can_only_rotate_until_reauthentication(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let config = SecurityConfig::for_tests("test");
        let hash_state = AppState::test_without_database();
        let password_hash = password::hash(
            &hash_state,
            PASSWORD,
            config.account_credential_pepper.as_ref().unwrap(),
        )
        .unwrap();
        sqlx::query("INSERT INTO users(id, display_name, status) VALUES('usr_bootstrap_test', 'Bootstrap', 'active')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO user_identifiers(id, user_id, kind, value, normalized_value, is_primary, verified_at)
             VALUES('uid_bootstrap_test', 'usr_bootstrap_test', 'email', 'bootstrap@example.test', 'bootstrap@example.test', TRUE, NOW())",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_credentials(id, user_id, password_hash, status, rotation_required)
             VALUES('ucr_bootstrap_test', 'usr_bootstrap_test', $1, 'active', TRUE)",
        )
        .bind(password_hash)
        .execute(&pool)
        .await
        .unwrap();

        let state = AppState::from_config(pool.clone(), config).with_communication(communication);
        let protected = self_service_router()
            .route("/protected", post(|| async { StatusCode::NO_CONTENT }))
            .layer(from_fn_with_state(state.clone(), require_management));
        let app = public_router().merge(protected).with_state(state);
        let authenticated = send(
            &app,
            "/authenticate",
            json!({ "email": "bootstrap@example.test", "password": PASSWORD }),
        )
        .await;
        assert_eq!(authenticated.status(), StatusCode::OK);
        let bootstrap_cookie = session_cookie(&authenticated);

        let blocked = send_with_cookie(&app, "/protected", &bootstrap_cookie, json!({})).await;
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
        let rotated = send_with_cookie(
            &app,
            "/credentials/rotate",
            &bootstrap_cookie,
            json!({ "password": "new correct horse battery" }),
        )
        .await;
        assert_eq!(rotated.status(), StatusCode::NO_CONTENT);
        let stale = send_with_cookie(&app, "/protected", &bootstrap_cookie, json!({})).await;
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

        let reauthenticated = send(
            &app,
            "/authenticate",
            json!({ "email": "bootstrap@example.test", "password": "new correct horse battery" }),
        )
        .await;
        assert_eq!(reauthenticated.status(), StatusCode::OK);
        let normal_cookie = session_cookie(&reauthenticated);
        let allowed = send_with_cookie(&app, "/protected", &normal_cookie, json!({})).await;
        assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn managed_signup_records_one_management_attributed_audit_event(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "owner@example.test").await;
        let user_id = verified["user_id"].as_str().unwrap();
        let tenant_id = verified["tenant_id"].as_str().unwrap();

        let (plane, event_type, actor_user, actor_tenant, actor_realm_user, target_id): (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        ) = sqlx::query_as(
            "SELECT plane, event_type, actor_user_id, actor_tenant_id, actor_realm_user_id,
                    target_id
             FROM plane_audit_events",
        )
        .fetch_one(&pool)
        .await
        .expect("exactly one audit event");
        assert_eq!(plane, "management");
        assert_eq!(event_type, "tenant.signup_completed");
        assert_eq!(actor_user.as_deref(), Some(user_id));
        assert_eq!(actor_tenant.as_deref(), Some(tenant_id));
        assert_eq!(actor_realm_user, None);
        assert_eq!(target_id, tenant_id);
    }

    /// A failed signup must leave nothing behind — no Tenant, no authority, and no audit event
    /// describing a change that never committed.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_replayed_verification_token_creates_no_second_tenant(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = management_app(pool.clone(), communication.clone());
        signup(&app, &communication, "owner@example.test").await;

        let action_url = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.0 == "verify_signup")
            .expect("verification message")
            .2;
        let token = Url::parse(&action_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
            .expect("token");
        // Counted as deltas: the published migration history seeds a legacy Workspace, so the
        // backfill leaves one Tenant behind on every migrated database.
        let tables = [
            "tenants",
            "users",
            "user_role_mappings",
            "plane_audit_events",
        ];
        let mut before = Vec::new();
        for table in tables {
            before.push(count(&pool, table).await);
        }

        let replay = send(&app, "/signup/verify", json!({ "token": token })).await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        for (table, before) in tables.into_iter().zip(before) {
            assert_eq!(
                count(&pool, table).await,
                before,
                "{table} gained a row from a replayed token"
            );
        }
    }

    pub(crate) async fn count(pool: &PgPool, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(pool)
            .await
            .unwrap()
    }
}
