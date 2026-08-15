use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use shared::{
    OperatorSignupSubmission, OperatorSignupVerification, ResendOperatorSignupRequest,
    StartOperatorSignupRequest, VerifyOperatorSignupRequest,
};
use sqlx::{Postgres, Transaction};

use crate::{
    AppState,
    audit::{self, AuditActor, AuditEvent, AuditMetadata},
    communication::{Communication, CommunicationKind},
    domain::{new_id, normalize_email, validate_name},
    error::KernelError,
    password,
};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/operator-signups", post(start_signup))
        .route("/operator-signups/resend", post(resend_signup))
        .route("/operator-signups/verify", post(verify_signup))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

fn response_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("pragma", HeaderValue::from_static("no-cache"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers
}

async fn start_signup(
    State(state): State<AppState>,
    Json(input): Json<StartOperatorSignupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<OperatorSignupSubmission>), KernelError> {
    let (_, email) = normalize_email(&input.email)?;
    let display_name = validate_name(&input.display_name)?;
    let workspace_name = validate_name(&input.workspace_name)?;
    if !throttle(&state, &email).await? {
        return Ok((
            StatusCode::ACCEPTED,
            response_headers(),
            Json(OperatorSignupSubmission { accepted: true }),
        ));
    }
    let pepper =
        state.security().credential_pepper.as_ref().ok_or_else(|| {
            KernelError::configuration("operator credential pepper is unavailable")
        })?;
    let password_hash = password::hash(&state, &input.password.0, pepper)?;
    let (token, token_verifier) = new_verifier(&state, "vfy")?;
    let mut transaction = state.db().begin().await?;
    let already_registered: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM operator_email_identifiers WHERE normalized_email=$1)",
    )
    .bind(&email)
    .fetch_one(&mut *transaction)
    .await?;
    if !already_registered {
        sqlx::query(
            "INSERT INTO pending_operator_signups
             (id,normalized_email,display_name,workspace_name,password_hash,verification_verifier,expires_at)
             VALUES($1,$2,$3,$4,$5,$6,NOW()+make_interval(secs=>$7))
             ON CONFLICT(normalized_email) DO UPDATE SET
               display_name=EXCLUDED.display_name,workspace_name=EXCLUDED.workspace_name,
               password_hash=EXCLUDED.password_hash,verification_verifier=EXCLUDED.verification_verifier,
               expires_at=EXCLUDED.expires_at,consumed_at=NULL,updated_at=NOW(),last_sent_at=NOW(),
               resend_count=pending_operator_signups.resend_count+1",
        )
        .bind(new_id("psg"))
        .bind(&email)
        .bind(display_name)
        .bind(workspace_name)
        .bind(password_hash)
        .bind(token_verifier)
        .bind(i32::try_from(state.security().signup_verification_ttl_seconds).map_err(|_| KernelError::Internal)?)
        .execute(&mut *transaction)
        .await
        .map_err(|error| KernelError::from_write(error, "signup is already pending"))?;
    }
    transaction.commit().await?;
    if !already_registered {
        send_verification(&state, email, token)?;
    }
    tracing::info!(
        registered = already_registered,
        "operator signup submission accepted"
    );
    Ok((
        StatusCode::ACCEPTED,
        response_headers(),
        Json(OperatorSignupSubmission { accepted: true }),
    ))
}

async fn resend_signup(
    State(state): State<AppState>,
    Json(input): Json<ResendOperatorSignupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<OperatorSignupSubmission>), KernelError> {
    let (_, email) = normalize_email(&input.email)?;
    if !throttle(&state, &email).await? {
        return Ok((
            StatusCode::ACCEPTED,
            response_headers(),
            Json(OperatorSignupSubmission { accepted: true }),
        ));
    }
    let (token, verifier) = new_verifier(&state, "vfy")?;
    let updated = sqlx::query(
        "UPDATE pending_operator_signups SET verification_verifier=$2,
         expires_at=NOW()+make_interval(secs=>$3),updated_at=NOW(),last_sent_at=NOW(),
         resend_count=resend_count+1 WHERE normalized_email=$1 AND consumed_at IS NULL",
    )
    .bind(&email)
    .bind(verifier)
    .bind(
        i32::try_from(state.security().signup_verification_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .execute(state.db())
    .await?
    .rows_affected()
        > 0;
    if updated {
        send_verification(&state, email, token)?;
    }
    tracing::info!(pending = updated, "operator signup resend accepted");
    Ok((
        StatusCode::ACCEPTED,
        response_headers(),
        Json(OperatorSignupSubmission { accepted: true }),
    ))
}

#[derive(sqlx::FromRow)]
struct PendingSignup {
    id: String,
    normalized_email: String,
    display_name: String,
    workspace_name: String,
    password_hash: String,
}

async fn verify_signup(
    State(state): State<AppState>,
    Json(input): Json<VerifyOperatorSignupRequest>,
) -> Result<(HeaderMap, Json<OperatorSignupVerification>), KernelError> {
    if input.token.0.len() > 512 {
        return Err(KernelError::invalid_credentials());
    }
    let verifier = verifier(&state, input.token.0.as_bytes())?;
    let mut transaction = state.db().begin().await?;
    let pending = sqlx::query_as::<_, PendingSignup>(
        "SELECT id,normalized_email,display_name,workspace_name,password_hash
         FROM pending_operator_signups WHERE verification_verifier=$1 AND consumed_at IS NULL
           AND expires_at>NOW() FOR UPDATE",
    )
    .bind(verifier)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::invalid_credentials)?;

    let operator_id = new_id("opr");
    let workspace_id = new_id("wsp");
    let login_name = format!("customer-{}", uuid::Uuid::new_v4().simple());
    sqlx::query("INSERT INTO operator_principals(id,login_name,display_name) VALUES($1,$2,$3)")
        .bind(&operator_id)
        .bind(login_name)
        .bind(&pending.display_name)
        .execute(&mut *transaction)
        .await
        .map_err(|error| KernelError::from_write(error, "operator already exists"))?;
    sqlx::query("INSERT INTO operator_credentials(id,operator_id,password_hash) VALUES($1,$2,$3)")
        .bind(new_id("ocd"))
        .bind(&operator_id)
        .bind(&pending.password_hash)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO operator_email_identifiers(id,operator_id,normalized_email,verified_at)
         VALUES($1,$2,$3,NOW())",
    )
    .bind(new_id("oei"))
    .bind(&operator_id)
    .bind(&pending.normalized_email)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "email is already registered"))?;
    sqlx::query("INSERT INTO customer_workspaces(id,name) VALUES($1,$2)")
        .bind(&workspace_id)
        .bind(&pending.workspace_name)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO customer_workspace_memberships(id,workspace_id,operator_id,role)
         VALUES($1,$2,$3,'owner')",
    )
    .bind(new_id("wmb"))
    .bind(&workspace_id)
    .bind(&operator_id)
    .execute(&mut *transaction)
    .await?;
    activate_invitations(&mut transaction, &operator_id, &pending.normalized_email).await?;
    sqlx::query(
        "UPDATE pending_operator_signups SET consumed_at=NOW(),updated_at=NOW() WHERE id=$1",
    )
    .bind(&pending.id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    let audit_realm = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: audit_realm,
            event_type: "operator.signup.verified",
            object_type: "operator",
            object_id: &operator_id,
            metadata: AuditMetadata {
                related_id: Some(workspace_id),
                ..AuditMetadata::default()
            },
        },
        AuditActor {
            operator_id: Some(&operator_id),
            ..AuditActor::default()
        },
    )
    .await?;
    transaction.commit().await?;
    tracing::info!(operator_id, "operator signup verified");
    Ok((
        response_headers(),
        Json(OperatorSignupVerification { verified: true }),
    ))
}

async fn activate_invitations(
    transaction: &mut Transaction<'_, Postgres>,
    operator_id: &str,
    email: &str,
) -> Result<(), KernelError> {
    let invitations: Vec<(String, String, String, String, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id,workspace_id,target_type,realm_id,client_id,created_by_operator_id
         FROM pending_management_invitations WHERE normalized_email=$1 AND revoked_at IS NULL
           AND activated_at IS NULL AND expires_at>NOW() FOR UPDATE",
        )
        .bind(email)
        .fetch_all(&mut **transaction)
        .await?;
    for (invitation_id, workspace_id, target_type, realm_id, client_id, creator) in invitations {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM management_access_grants WHERE operator_id=$1 AND target_type=$2
             AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4 AND revoked_at IS NULL FOR UPDATE",
        )
        .bind(operator_id)
        .bind(&target_type)
        .bind(&realm_id)
        .bind(client_id.as_deref())
        .fetch_optional(&mut **transaction)
        .await?;
        let grant_id = existing.unwrap_or_else(|| new_id("mag"));
        sqlx::query(
            "INSERT INTO management_access_grants
             (id,workspace_id,operator_id,target_type,realm_id,client_id,created_by_operator_id)
             VALUES($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT(id) DO UPDATE SET updated_at=NOW(),revoked_at=NULL",
        )
        .bind(&grant_id)
        .bind(workspace_id)
        .bind(operator_id)
        .bind(&target_type)
        .bind(&realm_id)
        .bind(client_id.as_deref())
        .bind(&creator)
        .execute(&mut **transaction)
        .await?;
        sqlx::query("DELETE FROM management_access_grant_permissions WHERE grant_id=$1")
            .bind(&grant_id)
            .execute(&mut **transaction)
            .await?;
        sqlx::query(
            "INSERT INTO management_access_grant_permissions(grant_id,permission_code)
             SELECT $2,permission_code FROM pending_management_invitation_permissions
             WHERE invitation_id=$1",
        )
        .bind(&invitation_id)
        .bind(&grant_id)
        .execute(&mut **transaction)
        .await?;
        let permission_codes: Vec<String> = sqlx::query_scalar(
            "SELECT permission_code FROM management_access_grant_permissions
             WHERE grant_id=$1 ORDER BY permission_code",
        )
        .bind(&grant_id)
        .fetch_all(&mut **transaction)
        .await?;
        audit::append_with_actor(
            transaction,
            AuditEvent {
                realm_id: &realm_id,
                event_type: "management.invitation.activated",
                object_type: "management_access",
                object_id: &grant_id,
                metadata: AuditMetadata {
                    kind: Some(target_type.clone()),
                    related_id: Some(operator_id.into()),
                    permission_codes: Some(permission_codes),
                    ..AuditMetadata::default()
                },
            },
            AuditActor {
                operator_id: Some(operator_id),
                ..AuditActor::default()
            },
        )
        .await?;
        sqlx::query("UPDATE pending_management_invitations SET activated_at=NOW(),updated_at=NOW() WHERE id=$1")
            .bind(invitation_id)
            .execute(&mut **transaction)
            .await?;
    }
    Ok(())
}

fn send_verification(state: &AppState, email: String, token: String) -> Result<(), KernelError> {
    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    url.set_path("/signup/verify");
    url.query_pairs_mut().append_pair("token", &token);
    state.communication().send(&Communication {
        kind: CommunicationKind::VerifySignup,
        recipient: email,
        action_url: url.into(),
    })
}

fn new_verifier(state: &AppState, prefix: &str) -> Result<(String, Vec<u8>), KernelError> {
    let mut random = [0_u8; 32];
    state.fill_random(&mut random)?;
    let token = format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(random));
    let verifier = verifier(state, token.as_bytes())?;
    Ok((token, verifier))
}

fn verifier(state: &AppState, value: &[u8]) -> Result<Vec<u8>, KernelError> {
    let key =
        state.security().credential_pepper.as_ref().ok_or_else(|| {
            KernelError::configuration("operator credential pepper is unavailable")
        })?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

async fn throttle(state: &AppState, email: &str) -> Result<bool, KernelError> {
    let email_fingerprint = verifier(state, email.as_bytes())?;
    let source_fingerprint = verifier(state, b"public-signup")?;
    let limit = i32::try_from(state.security().signup_attempts_per_hour)
        .map_err(|_| KernelError::Internal)?;
    let allowed: bool = sqlx::query_scalar(
        "INSERT INTO operator_signup_attempts
         (email_fingerprint,source_fingerprint,window_started_at,attempts)
         VALUES($1,$2,NOW(),1)
         ON CONFLICT(email_fingerprint,source_fingerprint) DO UPDATE SET
           attempts=CASE WHEN operator_signup_attempts.window_started_at<NOW()-INTERVAL '1 hour'
             THEN 1 ELSE operator_signup_attempts.attempts+1 END,
           window_started_at=CASE WHEN operator_signup_attempts.window_started_at<NOW()-INTERVAL '1 hour'
             THEN NOW() ELSE operator_signup_attempts.window_started_at END,
           blocked_until=CASE WHEN operator_signup_attempts.window_started_at>=NOW()-INTERVAL '1 hour'
             AND operator_signup_attempts.attempts+1>$3 THEN NOW()+INTERVAL '1 hour'
             ELSE NULL END
         RETURNING blocked_until IS NULL",
    )
    .bind(email_fingerprint)
    .bind(source_fingerprint)
    .bind(limit)
    .fetch_one(state.db())
    .await?;
    Ok(allowed)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Json, extract::State};
    use shared::{SecretInput, StartOperatorSignupRequest, VerifyOperatorSignupRequest};

    use crate::{AppState, communication::TestCommunication, config::SecurityConfig};

    async fn state(pool: sqlx::PgPool) -> (AppState, Arc<TestCommunication>) {
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config)
             VALUES('rlm_control','control','Control','http://localhost:3001/realms/control','{}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        config.customer_signup_enabled = true;
        let sink = Arc::new(TestCommunication::default());
        let state = AppState::from_config(pool, config).with_communication(sink.clone());
        (state, sink)
    }

    fn signup(email: &str) -> StartOperatorSignupRequest {
        StartOperatorSignupRequest {
            email: email.into(),
            display_name: "Ada Customer".into(),
            workspace_name: "Ada Labs".into(),
            password: SecretInput("correct horse battery".into()),
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn signup_verification_is_single_use_and_creates_an_owned_workspace(pool: sqlx::PgPool) {
        let (state, sink) = state(pool.clone()).await;
        let response = super::start_signup(State(state.clone()), Json(signup("ADA@Example.com")))
            .await
            .unwrap();
        assert_eq!(response.0, axum::http::StatusCode::ACCEPTED);
        let messages = sink.messages();
        assert_eq!(messages.len(), 1);
        assert!(!format!("{response:?}").contains("correct horse battery"));
        let url = url::Url::parse(&messages[0].2).unwrap();
        let token = url
            .query_pairs()
            .find(|(name, _)| name == "token")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let verified = super::verify_signup(
            State(state.clone()),
            Json(VerifyOperatorSignupRequest {
                token: SecretInput(token.clone()),
            }),
        )
        .await
        .unwrap();
        assert!(verified.1.0.verified);
        assert!(
            super::verify_signup(
                State(state),
                Json(VerifyOperatorSignupRequest {
                    token: SecretInput(token),
                }),
            )
            .await
            .is_err()
        );
        let row: (String, String, String) = sqlx::query_as(
            "SELECT e.normalized_email,w.name,m.role FROM operator_email_identifiers e
             JOIN customer_workspace_memberships m ON m.operator_id=e.operator_id
             JOIN customer_workspaces w ON w.id=m.workspace_id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            ("ada@example.com".into(), "Ada Labs".into(), "owner".into())
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn resend_rotates_the_verifier_and_registered_email_is_uniform(pool: sqlx::PgPool) {
        let (state, sink) = state(pool).await;
        let _ = super::start_signup(State(state.clone()), Json(signup("ada@example.com")))
            .await
            .unwrap();
        let first = sink.messages()[0].2.clone();
        let _ = super::resend_signup(
            State(state),
            Json(shared::ResendOperatorSignupRequest {
                email: "ada@example.com".into(),
            }),
        )
        .await
        .unwrap();
        let messages = sink.messages();
        assert_eq!(messages.len(), 2);
        assert_ne!(first, messages[1].2);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn verifying_the_exact_invited_email_activates_pending_access(pool: sqlx::PgPool) {
        let (state, sink) = state(pool.clone()).await;
        sqlx::query("INSERT INTO operator_principals(id,login_name,display_name) VALUES('opr_inviter','inviter','Inviter')")
            .execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO customer_workspaces(id,name) VALUES('wsp_inviter','Inviter workspace')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config) VALUES('rlm_invited','wsp_inviter','invited','Invited','https://invited.example','{}')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO pending_management_invitations(id,normalized_email,workspace_id,target_type,realm_id,created_by_operator_id,expires_at) VALUES('pmi_invited','invitee@example.com','wsp_inviter','realm','rlm_invited','opr_inviter',NOW()+INTERVAL '1 day')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO pending_management_invitation_permissions(invitation_id,permission_code) VALUES('pmi_invited','realm_read')")
            .execute(&pool).await.unwrap();
        let _ = super::start_signup(State(state.clone()), Json(signup("invitee@example.com")))
            .await
            .unwrap();
        let url = url::Url::parse(&sink.messages()[0].2).unwrap();
        let token = url
            .query_pairs()
            .find(|(name, _)| name == "token")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let _ = super::verify_signup(
            State(state),
            Json(VerifyOperatorSignupRequest {
                token: SecretInput(token),
            }),
        )
        .await
        .unwrap();
        let row: (String, String, String) = sqlx::query_as(
            "SELECT e.normalized_email,g.realm_id,p.permission_code
             FROM management_access_grants g
             JOIN operator_email_identifiers e ON e.operator_id=g.operator_id
             JOIN management_access_grant_permissions p ON p.grant_id=g.id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "invitee@example.com".into(),
                "rlm_invited".into(),
                "realm_read".into()
            )
        );
        let activated: bool = sqlx::query_scalar(
            "SELECT activated_at IS NOT NULL FROM pending_management_invitations WHERE id='pmi_invited'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(activated);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_claims_converge_and_rate_limits_keep_the_public_shape(pool: sqlx::PgPool) {
        let (state, sink) = state(pool.clone()).await;
        let (first, second) = tokio::join!(
            super::start_signup(State(state.clone()), Json(signup("race@example.com")),),
            super::start_signup(State(state.clone()), Json(signup("RACE@example.com")),)
        );
        assert_eq!(first.unwrap().0, axum::http::StatusCode::ACCEPTED);
        assert_eq!(second.unwrap().0, axum::http::StatusCode::ACCEPTED);
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pending_operator_signups WHERE normalized_email='race@example.com'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(pending, 1);

        sqlx::query(
            "UPDATE operator_signup_attempts SET attempts=100,blocked_until=NOW()+INTERVAL '1 hour'
             WHERE email_fingerprint=$1",
        )
        .bind(super::verifier(&state, b"race@example.com").unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let before = sink.messages().len();
        let throttled = super::start_signup(State(state), Json(signup("race@example.com")))
            .await
            .unwrap();
        assert_eq!(throttled.0, axum::http::StatusCode::ACCEPTED);
        assert!(throttled.2.0.accepted);
        assert_eq!(sink.messages().len(), before);
    }
}
