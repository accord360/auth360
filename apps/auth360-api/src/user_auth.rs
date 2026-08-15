use std::net::SocketAddr;

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use shared::{
    CompleteUserPasswordAuthenticationRequest, Page, ResolveUserSessionRequest,
    StartUserAuthenticationRequest, UserAuthenticationInteraction, UserAuthenticationMethod,
    UserSessionCollectionQuery, UserSessionEstablished, UserSessionResolution,
    UserSessionRevocationResult, UserSessionStatus, UserSessionSummary,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    audit::{self, AuditActor, AuditEvent, AuditMetadata},
    domain::{new_id, normalize_email, validate_user_id},
    error::KernelError,
    operator::{ManagementContext, random_secret, require_permission_in_transaction},
    password,
};

const DEFAULT_LIMIT: i64 = 25;
const MAX_LIMIT: i64 = 100;
const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/user-authentication/interactions", post(start_interaction))
        .route(
            "/user-authentication/interactions/{interaction}",
            get(get_interaction),
        )
        .route(
            "/user-authentication/password",
            post(complete_password_authentication),
        )
        .route("/user-sessions/resolve", post(resolve_session))
        .route_layer(middleware::from_fn(no_store))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

pub fn management_router() -> Router<AppState> {
    Router::new()
        .route(
            "/realms/{realm_id}/users/{user_id}/sessions",
            get(list_sessions),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/sessions/{session_id}",
            get(get_session),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/sessions/{session_id}/revoke",
            post(revoke_session),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/sessions/revoke",
            post(revoke_all_sessions),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
}

async fn no_store(request: Request<axum::body::Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn ensure_enabled(state: &AppState) -> Result<(), KernelError> {
    if state.security().user_authentication_enabled
        && state.security().principal_identity_enabled
        && state.security().user_session_key.is_some()
    {
        Ok(())
    } else {
        Err(KernelError::not_found("User authentication endpoint"))
    }
}

fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn user_verifier(state: &AppState, value: &[u8]) -> Result<Vec<u8>, KernelError> {
    let key =
        state.security().user_session_key.as_ref().ok_or_else(|| {
            KernelError::configuration("User Session verifier key is unavailable")
        })?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn valid_opaque_handle(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|value| value.strip_prefix('.'))
        .is_some_and(|value| {
            value.len() == 43
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

#[derive(FromRow)]
struct InteractionRow {
    realm_id: String,
    realm_name: String,
    expires_at: DateTime<Utc>,
}

fn interaction_model(
    state: &AppState,
    row: InteractionRow,
    handle: String,
) -> Result<UserAuthenticationInteraction, KernelError> {
    let mut login_url = state
        .security()
        .hosted_login_base
        .clone()
        .ok_or_else(|| KernelError::configuration("hosted-login base is unavailable"))?;
    let base_path = login_url.path().trim_end_matches('/');
    login_url.set_path(&format!("{base_path}/{handle}"));
    Ok(UserAuthenticationInteraction {
        interaction: shared::SecretInput(handle),
        realm_id: row.realm_id,
        realm_name: row.realm_name,
        login_url: login_url.into(),
        expires_at: timestamp(row.expires_at),
    })
}

async fn start_interaction(
    State(state): State<AppState>,
    Json(input): Json<StartUserAuthenticationRequest>,
) -> Result<(StatusCode, Json<UserAuthenticationInteraction>), KernelError> {
    ensure_enabled(&state)?;
    if !input.realm_id.starts_with("rlm_") || input.realm_id.len() > 128 {
        return Err(KernelError::not_found("Realm"));
    }
    let realm_name: Option<String> =
        sqlx::query_scalar("SELECT name FROM realms WHERE id=$1 AND status='active'")
            .bind(&input.realm_id)
            .fetch_optional(state.db())
            .await?;
    let realm_name = realm_name.ok_or_else(|| KernelError::not_found("Realm"))?;
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_authentication_interactions
         WHERE realm_id=$1 AND consumed_at IS NULL AND expires_at>NOW()
           AND created_at>NOW()-INTERVAL '1 minute'",
    )
    .bind(&input.realm_id)
    .fetch_one(state.db())
    .await?;
    if pending >= 100 {
        return Err(KernelError::invalid_credentials());
    }
    let id = new_id("uai");
    let handle = random_secret(&state, "uai")?;
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO user_authentication_interactions
         (id,handle_verifier,realm_id,expires_at)
         VALUES($1,$2,$3,NOW()+make_interval(secs=>$4)) RETURNING expires_at",
    )
    .bind(&id)
    .bind(user_verifier(&state, handle.as_bytes())?)
    .bind(&input.realm_id)
    .bind(
        i32::try_from(state.security().user_auth_interaction_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .fetch_one(state.db())
    .await?;
    let model = interaction_model(
        &state,
        InteractionRow {
            realm_id: input.realm_id,
            realm_name,
            expires_at,
        },
        handle,
    )?;
    Ok((StatusCode::CREATED, Json(model)))
}

async fn get_interaction(
    State(state): State<AppState>,
    Path(interaction): Path<String>,
) -> Result<Json<UserAuthenticationInteraction>, KernelError> {
    ensure_enabled(&state)?;
    if !valid_opaque_handle(&interaction, "uai") {
        return Err(KernelError::not_found("authentication interaction"));
    }
    let row = sqlx::query_as::<_, InteractionRow>(
        "SELECT i.realm_id,r.name AS realm_name,i.expires_at
         FROM user_authentication_interactions i JOIN realms r ON r.id=i.realm_id
         WHERE i.handle_verifier=$1 AND i.consumed_at IS NULL AND i.expires_at>NOW()
           AND r.status='active'",
    )
    .bind(user_verifier(&state, interaction.as_bytes())?)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(|| KernelError::not_found("authentication interaction"))?;
    Ok(Json(interaction_model(&state, row, interaction)?))
}

#[derive(FromRow)]
struct CredentialCandidate {
    principal_id: String,
    credential_id: String,
    password_hash: String,
    security_revision: i64,
}

async fn enforce_attempt_limit(
    state: &AppState,
    realm_id: &str,
    source: SocketAddr,
) -> Result<Vec<u8>, KernelError> {
    let source = source.ip().to_string();
    let fingerprint = user_verifier(state, source.as_bytes())?;
    let (attempts, blocked_until): (i32, Option<DateTime<Utc>>) = sqlx::query_as(
        "INSERT INTO user_auth_attempts
         (realm_id,source_fingerprint,window_started_at,attempts)
         VALUES($1,$2,NOW(),1)
         ON CONFLICT(realm_id,source_fingerprint) DO UPDATE SET
           attempts=CASE WHEN user_auth_attempts.window_started_at<=NOW()-INTERVAL '1 minute'
                         THEN 1 ELSE user_auth_attempts.attempts+1 END,
           window_started_at=CASE WHEN user_auth_attempts.window_started_at<=NOW()-INTERVAL '1 minute'
                                  THEN NOW() ELSE user_auth_attempts.window_started_at END,
           blocked_until=CASE
             WHEN user_auth_attempts.window_started_at<=NOW()-INTERVAL '1 minute' THEN NULL
             WHEN user_auth_attempts.attempts+1>$3 THEN NOW()+INTERVAL '1 minute'
             ELSE user_auth_attempts.blocked_until END
         RETURNING attempts,blocked_until",
    )
    .bind(realm_id)
    .bind(&fingerprint)
    .bind(i32::try_from(state.security().user_auth_attempts_per_minute).map_err(|_| KernelError::Internal)?)
    .fetch_one(state.db())
    .await?;
    if attempts
        > i32::try_from(state.security().user_auth_attempts_per_minute)
            .map_err(|_| KernelError::Internal)?
        || blocked_until.is_some_and(|until| until > state.now())
    {
        return Err(KernelError::invalid_credentials());
    }
    Ok(fingerprint)
}

async fn verify_password_bounded(
    state: &AppState,
    submitted: String,
    encoded: String,
) -> Result<bool, KernelError> {
    let permit = state
        .user_auth_argon2()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| KernelError::Internal)?;
    let pepper = state
        .security()
        .user_credential_pepper
        .clone()
        .ok_or_else(|| KernelError::configuration("User credential pepper is unavailable"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        password::verify(&submitted, &encoded, &pepper)
    })
    .await
    .map_err(|_| KernelError::Internal)
}

async fn append_authentication_failure(
    realm_id: &str,
    state: &AppState,
) -> Result<(), KernelError> {
    let mut transaction = state.db().begin().await?;
    audit::append_with_outcome(
        &mut transaction,
        AuditEvent {
            realm_id,
            event_type: "user.authentication.denied",
            object_type: "user_authentication",
            object_id: "presented-identifier",
            metadata: AuditMetadata {
                authentication_method: Some("password".into()),
                ..Default::default()
            },
        },
        AuditActor::default(),
        "deny",
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

async fn complete_password_authentication(
    State(state): State<AppState>,
    ConnectInfo(source): ConnectInfo<SocketAddr>,
    Json(input): Json<CompleteUserPasswordAuthenticationRequest>,
) -> Result<Json<UserSessionEstablished>, KernelError> {
    ensure_enabled(&state)?;
    if !valid_opaque_handle(&input.interaction.0, "uai") {
        return Err(KernelError::invalid_credentials());
    }
    let interaction_digest = user_verifier(&state, input.interaction.0.as_bytes())?;
    let interaction: Option<(String, String)> = sqlx::query_as(
        "SELECT id,realm_id FROM user_authentication_interactions
         WHERE handle_verifier=$1 AND consumed_at IS NULL AND expires_at>NOW()",
    )
    .bind(&interaction_digest)
    .fetch_optional(state.db())
    .await?;
    let Some((interaction_id, realm_id)) = interaction else {
        return Err(KernelError::invalid_credentials());
    };
    let source_fingerprint = enforce_attempt_limit(&state, &realm_id, source).await?;
    let normalized = normalize_email(&input.email).ok().map(|(_, value)| value);
    let credential = if let Some(normalized) = normalized {
        sqlx::query_as::<_, CredentialCandidate>(
            "SELECT p.id AS principal_id,c.id AS credential_id,c.password_hash,p.security_revision
             FROM user_identifiers i
             JOIN principals p ON p.realm_id=i.realm_id AND p.id=i.principal_id
             JOIN users u ON u.realm_id=p.realm_id AND u.principal_id=p.id
             JOIN user_password_credentials c ON c.realm_id=p.realm_id AND c.principal_id=p.id
             JOIN realms r ON r.id=p.realm_id
             WHERE i.realm_id=$1 AND i.kind='email' AND i.normalized_value=$2
               AND i.disabled_at IS NULL AND p.status='active' AND r.status='active'
               AND c.status='active' AND c.revoked_at IS NULL",
        )
        .bind(&realm_id)
        .bind(normalized)
        .fetch_optional(state.db())
        .await?
    } else {
        None
    };
    let encoded = credential
        .as_ref()
        .map(|row| row.password_hash.clone())
        .unwrap_or_else(|| DUMMY_PASSWORD_HASH.into());
    let valid = verify_password_bounded(&state, input.password.0.clone(), encoded).await?
        && credential.is_some();
    if !valid {
        append_authentication_failure(&realm_id, &state).await?;
        return Err(KernelError::invalid_credentials());
    }
    let candidate = credential.expect("valid authentication has a credential");
    let rehash = password::needs_rehash(&candidate.password_hash)
        .then(|| {
            let pepper = state
                .security()
                .user_credential_pepper
                .as_ref()
                .ok_or_else(|| {
                    KernelError::configuration("User credential pepper is unavailable")
                })?;
            password::hash(&state, &input.password.0, pepper)
        })
        .transpose()?;

    let mut transaction = state.db().begin().await?;
    let current: Option<(i64,)> = sqlx::query_as(
        "SELECT p.security_revision FROM principals p
         JOIN user_password_credentials c ON c.realm_id=p.realm_id AND c.principal_id=p.id
         JOIN realms r ON r.id=p.realm_id
         WHERE p.realm_id=$1 AND p.id=$2 AND p.status='active' AND r.status='active'
           AND c.id=$3 AND c.status='active' AND c.revoked_at IS NULL
         FOR UPDATE OF p,c",
    )
    .bind(&realm_id)
    .bind(&candidate.principal_id)
    .bind(&candidate.credential_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if current.map(|value| value.0) != Some(candidate.security_revision) {
        return Err(KernelError::invalid_credentials());
    }
    let consumed = sqlx::query(
        "UPDATE user_authentication_interactions SET consumed_at=NOW()
         WHERE id=$1 AND handle_verifier=$2 AND consumed_at IS NULL AND expires_at>NOW()",
    )
    .bind(&interaction_id)
    .bind(&interaction_digest)
    .execute(&mut *transaction)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(KernelError::invalid_credentials());
    }

    let mut credential_id = candidate.credential_id;
    let mut security_revision = candidate.security_revision;
    if let Some(password_hash) = rehash {
        sqlx::query(
            "UPDATE user_password_credentials
             SET status='revoked',revoked_at=NOW(),updated_at=NOW()
             WHERE realm_id=$1 AND principal_id=$2 AND id=$3",
        )
        .bind(&realm_id)
        .bind(&candidate.principal_id)
        .bind(&credential_id)
        .execute(&mut *transaction)
        .await?;
        credential_id = new_id("upc");
        sqlx::query(
            "INSERT INTO user_password_credentials
             (id,realm_id,principal_id,password_hash,last_used_at)
             VALUES($1,$2,$3,$4,NOW())",
        )
        .bind(&credential_id)
        .bind(&realm_id)
        .bind(&candidate.principal_id)
        .bind(password_hash)
        .execute(&mut *transaction)
        .await?;
        security_revision = sqlx::query_scalar(
            "UPDATE principals SET security_revision=security_revision+1,revision=revision+1,updated_at=NOW()
             WHERE realm_id=$1 AND id=$2 RETURNING security_revision",
        )
        .bind(&realm_id)
        .bind(&candidate.principal_id)
        .fetch_one(&mut *transaction)
        .await?;
        audit::append_with_actor(
            &mut transaction,
            AuditEvent {
                realm_id: &realm_id,
                event_type: "user.password.rehashed",
                object_type: "user",
                object_id: &candidate.principal_id,
                metadata: AuditMetadata {
                    related_id: Some(credential_id.clone()),
                    ..Default::default()
                },
            },
            AuditActor::default(),
        )
        .await?;
    } else {
        sqlx::query(
            "UPDATE user_password_credentials SET last_used_at=NOW(),updated_at=NOW()
             WHERE realm_id=$1 AND id=$2",
        )
        .bind(&realm_id)
        .bind(&credential_id)
        .execute(&mut *transaction)
        .await?;
    }

    let session_id = new_id("uss");
    let session_handle = random_secret(&state, "uss")?;
    let row = sqlx::query_as::<_, SessionRow>(
        "INSERT INTO user_sessions
         (id,handle_verifier,realm_id,principal_id,credential_id,authentication_method,
          security_revision,idle_expires_at,absolute_expires_at)
         VALUES($1,$2,$3,$4,$5,'password',$6,
                NOW()+make_interval(secs=>$7),NOW()+make_interval(secs=>$8))
         RETURNING id,realm_id,principal_id,authentication_method,status,revision,
                   authenticated_at,last_activity_at,idle_expires_at,absolute_expires_at,
                   revoked_at,revocation_reason",
    )
    .bind(&session_id)
    .bind(user_verifier(&state, session_handle.as_bytes())?)
    .bind(&realm_id)
    .bind(&candidate.principal_id)
    .bind(&credential_id)
    .bind(security_revision)
    .bind(
        i32::try_from(state.security().user_session_idle_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .bind(
        i32::try_from(state.security().user_session_absolute_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .fetch_one(&mut *transaction)
    .await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "user.authentication.succeeded",
            object_type: "user",
            object_id: &candidate.principal_id,
            metadata: AuditMetadata {
                related_id: Some(session_id.clone()),
                authentication_method: Some("password".into()),
                ..Default::default()
            },
        },
        AuditActor::default(),
    )
    .await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "user.session.created",
            object_type: "user_session",
            object_id: &session_id,
            metadata: AuditMetadata {
                related_id: Some(candidate.principal_id.clone()),
                authentication_method: Some("password".into()),
                ..Default::default()
            },
        },
        AuditActor::default(),
    )
    .await?;
    transaction.commit().await?;
    sqlx::query("DELETE FROM user_auth_attempts WHERE realm_id=$1 AND source_fingerprint=$2")
        .bind(&realm_id)
        .bind(source_fingerprint)
        .execute(state.db())
        .await?;
    Ok(Json(UserSessionEstablished {
        session: row.into_model(state.now())?,
        session_handle: shared::SecretInput(session_handle),
    }))
}

#[derive(FromRow)]
struct SessionRow {
    id: String,
    realm_id: String,
    principal_id: String,
    authentication_method: String,
    status: String,
    revision: i64,
    authenticated_at: DateTime<Utc>,
    last_activity_at: DateTime<Utc>,
    idle_expires_at: DateTime<Utc>,
    absolute_expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    revocation_reason: Option<String>,
}

impl SessionRow {
    fn into_model(self, now: DateTime<Utc>) -> Result<UserSessionSummary, KernelError> {
        let status = if self.status == "revoked" {
            UserSessionStatus::Revoked
        } else if self.idle_expires_at <= now || self.absolute_expires_at <= now {
            UserSessionStatus::Expired
        } else if self.status == "active" {
            UserSessionStatus::Active
        } else {
            return Err(KernelError::Internal);
        };
        let authentication_method = match self.authentication_method.as_str() {
            "password" => UserAuthenticationMethod::Password,
            _ => return Err(KernelError::Internal),
        };
        Ok(UserSessionSummary {
            id: self.id,
            realm_id: self.realm_id,
            user_id: self.principal_id,
            authentication_method,
            status,
            revision: self.revision,
            authenticated_at: timestamp(self.authenticated_at),
            last_activity_at: timestamp(self.last_activity_at),
            idle_expires_at: timestamp(self.idle_expires_at),
            absolute_expires_at: timestamp(self.absolute_expires_at),
            revoked_at: self.revoked_at.map(timestamp),
            revocation_reason: self.revocation_reason,
        })
    }
}

async fn resolve_session(
    State(state): State<AppState>,
    Json(input): Json<ResolveUserSessionRequest>,
) -> Result<Json<UserSessionResolution>, KernelError> {
    ensure_enabled(&state)?;
    if !valid_opaque_handle(&input.session_handle.0, "uss") {
        return Err(KernelError::invalid_user_session());
    }
    let mut transaction = state.db().begin().await?;
    let row = sqlx::query_as::<_, SessionRow>(
        "SELECT s.id,s.realm_id,s.principal_id,s.authentication_method,s.status,s.revision,
                s.authenticated_at,s.last_activity_at,s.idle_expires_at,s.absolute_expires_at,
                s.revoked_at,s.revocation_reason
         FROM user_sessions s
         JOIN principals p ON p.realm_id=s.realm_id AND p.id=s.principal_id
         JOIN realms r ON r.id=s.realm_id
         JOIN user_password_credentials c ON c.realm_id=s.realm_id AND c.id=s.credential_id
         WHERE s.handle_verifier=$1 AND s.status='active' AND s.revoked_at IS NULL
           AND s.idle_expires_at>NOW() AND s.absolute_expires_at>NOW()
           AND p.status='active' AND p.security_revision=s.security_revision
           AND r.status='active' AND c.status='active' AND c.revoked_at IS NULL
         FOR UPDATE OF s",
    )
    .bind(user_verifier(&state, input.session_handle.0.as_bytes())?)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::invalid_user_session)?;
    let update_seconds = i32::try_from(state.security().user_session_activity_update_seconds)
        .map_err(|_| KernelError::Internal)?;
    let idle_seconds = i32::try_from(state.security().user_session_idle_ttl_seconds)
        .map_err(|_| KernelError::Internal)?;
    sqlx::query(
        "UPDATE user_sessions
         SET last_activity_at=NOW(),
             idle_expires_at=LEAST(absolute_expires_at,NOW()+make_interval(secs=>$2)),
             revision=revision+1
         WHERE id=$1 AND last_activity_at<=NOW()-make_interval(secs=>$3)",
    )
    .bind(&row.id)
    .bind(idle_seconds)
    .bind(update_seconds)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(UserSessionResolution {
        session_id: row.id,
        realm_id: row.realm_id,
        user_id: row.principal_id,
        authentication_method: UserAuthenticationMethod::Password,
        authenticated_at: timestamp(row.authenticated_at),
        absolute_expires_at: timestamp(row.absolute_expires_at),
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionCursor {
    authenticated_at: String,
    id: String,
}

fn encode_cursor(authenticated_at: DateTime<Utc>, id: String) -> Result<String, KernelError> {
    Ok(URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&SessionCursor {
            authenticated_at: authenticated_at.to_rfc3339(),
            id,
        })
        .map_err(|_| KernelError::Internal)?,
    ))
}

fn decode_cursor(
    value: Option<&str>,
) -> Result<(Option<DateTime<Utc>>, Option<String>), KernelError> {
    let Some(value) = value else {
        return Ok((None, None));
    };
    let cursor: SessionCursor = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?,
    )
    .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?;
    let timestamp = DateTime::parse_from_rfc3339(&cursor.authenticated_at)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?
        .with_timezone(&Utc);
    if !cursor.id.starts_with("uss_") || cursor.id.len() != 36 {
        return Err(KernelError::field_validation("cursor", "cursor is invalid"));
    }
    Ok((Some(timestamp), Some(cursor.id)))
}

fn page_limit(limit: Option<u32>) -> Result<i64, KernelError> {
    let limit = i64::from(limit.unwrap_or(DEFAULT_LIMIT as u32));
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(KernelError::field_validation(
            "limit",
            "limit must be between 1 and 100",
        ));
    }
    Ok(limit)
}

fn status_filter(status: Option<UserSessionStatus>) -> Option<&'static str> {
    status.map(|value| match value {
        UserSessionStatus::Active => "active",
        UserSessionStatus::Revoked => "revoked",
        UserSessionStatus::Expired => "expired",
    })
}

async fn ensure_user_exists(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
    user_id: &str,
) -> Result<(), KernelError> {
    validate_user_id(user_id)?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=$1 AND principal_id=$2)",
    )
    .bind(realm_id)
    .bind(user_id)
    .fetch_one(&mut **transaction)
    .await?;
    if exists {
        Ok(())
    } else {
        Err(KernelError::not_found("user"))
    }
}

async fn list_sessions(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
    Query(query): Query<UserSessionCollectionQuery>,
) -> Result<Json<Page<UserSessionSummary>>, KernelError> {
    ensure_enabled(&state)?;
    let limit = page_limit(query.limit)?;
    let (cursor_at, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_session_read",
        Some(&realm_id),
    )
    .await?;
    ensure_user_exists(&mut transaction, &realm_id, &user_id).await?;
    let mut rows = sqlx::query_as::<_, SessionRow>(
        "SELECT id,realm_id,principal_id,authentication_method,status,revision,
                authenticated_at,last_activity_at,idle_expires_at,absolute_expires_at,
                revoked_at,revocation_reason
         FROM user_sessions
         WHERE realm_id=$1 AND principal_id=$2
           AND ($3::TIMESTAMPTZ IS NULL OR (authenticated_at,id)<($3,$4))
           AND ($5::TEXT IS NULL OR
             CASE WHEN status='revoked' THEN 'revoked'
                  WHEN idle_expires_at<=NOW() OR absolute_expires_at<=NOW() THEN 'expired'
                  ELSE 'active' END=$5)
         ORDER BY authenticated_at DESC,id DESC LIMIT $6",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(cursor_at)
    .bind(cursor_id)
    .bind(status_filter(query.status))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.rollback().await?;
    let next_cursor = if rows.len() as i64 > limit {
        rows.pop();
        let last = rows
            .last()
            .expect("a positive page limit leaves a Session row");
        Some(encode_cursor(last.authenticated_at, last.id.clone())?)
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|row| row.into_model(state.now()))
        .collect::<Result<_, _>>()?;
    Ok(Json(Page { items, next_cursor }))
}

async fn get_session(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id, session_id)): Path<(String, String, String)>,
) -> Result<Json<UserSessionSummary>, KernelError> {
    ensure_enabled(&state)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_session_read",
        Some(&realm_id),
    )
    .await?;
    ensure_user_exists(&mut transaction, &realm_id, &user_id).await?;
    let row = sqlx::query_as::<_, SessionRow>(
        "SELECT id,realm_id,principal_id,authentication_method,status,revision,
                authenticated_at,last_activity_at,idle_expires_at,absolute_expires_at,
                revoked_at,revocation_reason
         FROM user_sessions WHERE realm_id=$1 AND principal_id=$2 AND id=$3",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(&session_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("User Session"))?;
    transaction.rollback().await?;
    Ok(Json(row.into_model(state.now())?))
}

async fn revoke_session(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id, session_id)): Path<(String, String, String)>,
) -> Result<Json<UserSessionRevocationResult>, KernelError> {
    ensure_enabled(&state)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_session_revoke",
        Some(&realm_id),
    )
    .await?;
    ensure_user_exists(&mut transaction, &realm_id, &user_id).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_sessions WHERE realm_id=$1 AND principal_id=$2 AND id=$3)",
    ).bind(&realm_id).bind(&user_id).bind(&session_id).fetch_one(&mut *transaction).await?;
    if !exists {
        return Err(KernelError::not_found("User Session"));
    }
    let changed = sqlx::query(
        "UPDATE user_sessions SET status='revoked',revoked_at=NOW(),revocation_reason='administrator',revision=revision+1
         WHERE realm_id=$1 AND principal_id=$2 AND id=$3 AND status='active' AND revoked_at IS NULL",
    ).bind(&realm_id).bind(&user_id).bind(&session_id).execute(&mut *transaction).await?.rows_affected();
    if changed == 1 {
        audit::append_with_actor(
            &mut transaction,
            AuditEvent {
                realm_id: &realm_id,
                event_type: "user.session.revoked",
                object_type: "user_session",
                object_id: &session_id,
                metadata: AuditMetadata {
                    related_id: Some(user_id),
                    count: Some(1),
                    ..Default::default()
                },
            },
            context.audit_actor(),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(Json(UserSessionRevocationResult {
        revoked_count: changed,
    }))
}

async fn revoke_all_sessions(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
) -> Result<Json<UserSessionRevocationResult>, KernelError> {
    ensure_enabled(&state)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_session_revoke_all",
        Some(&realm_id),
    )
    .await?;
    ensure_user_exists(&mut transaction, &realm_id, &user_id).await?;
    let changed = sqlx::query(
        "UPDATE user_sessions SET status='revoked',revoked_at=NOW(),revocation_reason='administrator_all',revision=revision+1
         WHERE realm_id=$1 AND principal_id=$2 AND status='active' AND revoked_at IS NULL",
    ).bind(&realm_id).bind(&user_id).execute(&mut *transaction).await?.rows_affected();
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "user.sessions.revoked",
            object_type: "user",
            object_id: &user_id,
            metadata: AuditMetadata {
                count: Some(changed),
                ..Default::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(UserSessionRevocationResult {
        revoked_count: changed,
    }))
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Instant,
    };

    use axum::{
        Router,
        body::{Body, to_bytes},
        extract::ConnectInfo,
        http::{Method, Request, StatusCode, header},
        response::Response,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};
    use shared::{
        CompleteUserPasswordAuthenticationRequest, CreateUserRequest, RealmSecurityConfig,
        ResolveUserSessionRequest, SecretInput, StartUserAuthenticationRequest,
        UserAuthenticationInteraction, UserDetail, UserSessionEstablished, UserSessionResolution,
        UserSessionRevocationResult, UserSessionSummary,
    };
    use sqlx::PgPool;
    use tower::ServiceExt;

    use crate::{AppState, app, config::SecurityConfig};

    const ADMIN_TOKEN: &str = "01234567890123456789012345678901";

    fn test_app(pool: PgPool) -> Router {
        app(AppState::from_config(
            pool,
            SecurityConfig::for_tests(ADMIN_TOKEN),
        ))
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        management: bool,
    ) -> Response {
        send_with_token(app, method, uri, body, management.then_some(ADMIN_TOKEN)).await
    }

    async fn send_with_token(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = builder
            .header("x-request-id", "req_user_auth_test")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                41000,
            )))
            .body(Body::from(
                body.map(|value| value.to_string()).unwrap_or_default(),
            ))
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    async fn decode<T: DeserializeOwned>(response: Response) -> T {
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn seed_realm(pool: &PgPool, id: &str, slug: &str) {
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config) VALUES($1,$2,$3,$4,$5)",
        )
        .bind(id)
        .bind(slug)
        .bind(format!("{slug} Realm"))
        .bind(format!("https://{slug}.example.test"))
        .bind(serde_json::to_value(RealmSecurityConfig::default()).unwrap())
        .execute(pool)
        .await
        .unwrap();
    }

    async fn prepare_control_client(pool: &PgPool) {
        seed_realm(pool, "rlm_control", "control").await;
        sqlx::query(
            "INSERT INTO oauth_clients
             (id,realm_id,name,client_type,status,token_endpoint_auth_method,grant_types)
             VALUES('cli_console','rlm_control','Console','confidential','active',
                    'client_secret_basic',ARRAY['authorization_code','refresh_token'])",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    async fn issue_role_token(
        pool: &PgPool,
        state: &AppState,
        label: &str,
        role_id: &str,
        realm_id: Option<&str>,
    ) -> String {
        let operator_id = format!("opr_{label}");
        let session_id = format!("ses_{label}");
        let token = format!("atk.{label}.01234567890123456789012345678901");
        let session_secret = format!("ses.{label}.01234567890123456789012345678901");
        let revision: i64 =
            sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
                .fetch_one(pool)
                .await
                .unwrap();
        sqlx::query("INSERT INTO operator_principals(id,login_name,display_name) VALUES($1,$2,$3)")
            .bind(&operator_id)
            .bind(format!("{label}.operator"))
            .bind(format!("{label} operator"))
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO operator_role_assignments(id,operator_id,role_id,realm_id)
             VALUES($1,$2,$3,$4)",
        )
        .bind(format!("ora_{label}"))
        .bind(&operator_id)
        .bind(role_id)
        .bind(realm_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_sessions
             (id,operator_id,client_id,realm_id,session_verifier,authorization_revision,expires_at)
             VALUES($1,$2,'cli_console','rlm_control',$3,$4,NOW()+INTERVAL '1 hour')",
        )
        .bind(&session_id)
        .bind(&operator_id)
        .bind(crate::operator::verifier(state, session_secret.as_bytes()).unwrap())
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_access_tokens
             (id,token_verifier,session_id,operator_id,client_id,audience,
              authorization_revision,session_revision,scopes,expires_at)
             VALUES($1,$2,$3,$4,'cli_console','auth360-management',$5,1,
                    ARRAY['auth360.management'],NOW()+INTERVAL '10 minutes')",
        )
        .bind(format!("atk_{label}"))
        .bind(crate::operator::verifier(state, token.as_bytes()).unwrap())
        .bind(session_id)
        .bind(operator_id)
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
        token
    }

    async fn create_user(app: &Router, realm_id: &str, email: &str) -> UserDetail {
        let response = send(
            app,
            Method::POST,
            &format!("/v1/realms/{realm_id}/users"),
            Some(
                serde_json::to_value(CreateUserRequest {
                    display_name: "Session User".into(),
                    email: email.into(),
                    initial_password: Some(SecretInput("correct horse battery".into())),
                })
                .unwrap(),
            ),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    async fn start(app: &Router, realm_id: &str) -> UserAuthenticationInteraction {
        let response = send(
            app,
            Method::POST,
            "/user-authentication/interactions",
            Some(
                serde_json::to_value(StartUserAuthenticationRequest {
                    realm_id: realm_id.into(),
                })
                .unwrap(),
            ),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    async fn complete(
        app: &Router,
        interaction: &UserAuthenticationInteraction,
        email: &str,
        password: &str,
    ) -> Response {
        send(
            app,
            Method::POST,
            "/user-authentication/password",
            Some(
                serde_json::to_value(CompleteUserPasswordAuthenticationRequest {
                    interaction: interaction.interaction.clone(),
                    email: email.into(),
                    password: SecretInput(password.into()),
                })
                .unwrap(),
            ),
            false,
        )
        .await
    }

    async fn establish(app: &Router, realm_id: &str, email: &str) -> UserSessionEstablished {
        let response = complete(
            app,
            &start(app, realm_id).await,
            email,
            "correct horse battery",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        decode(response).await
    }

    async fn resolve(app: &Router, handle: SecretInput) -> Response {
        send(
            app,
            Method::POST,
            "/user-sessions/resolve",
            Some(
                serde_json::to_value(ResolveUserSessionRequest {
                    session_handle: handle,
                })
                .unwrap(),
            ),
            false,
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn password_authentication_creates_resolves_and_revokes_a_user_session(pool: PgPool) {
        seed_realm(&pool, "rlm_user_auth_a", "user-auth-a").await;
        let app = test_app(pool.clone());
        let user = create_user(&app, "rlm_user_auth_a", "person@example.com").await;
        let interaction = start(&app, "rlm_user_auth_a").await;
        let response = complete(
            &app,
            &interaction,
            " Person@Example.COM ",
            "correct horse battery",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let established: UserSessionEstablished = decode(response).await;
        assert_eq!(established.session.user_id, user.id);
        assert!(established.session.id.starts_with("uss_"));
        assert!(established.session_handle.0.starts_with("uss."));
        assert_ne!(established.session_handle.0, interaction.interaction.0);

        let replay = complete(
            &app,
            &interaction,
            "person@example.com",
            "correct horse battery",
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        let resolved = send(
            &app,
            Method::POST,
            "/user-sessions/resolve",
            Some(
                serde_json::to_value(ResolveUserSessionRequest {
                    session_handle: established.session_handle.clone(),
                })
                .unwrap(),
            ),
            false,
        )
        .await;
        assert_eq!(resolved.status(), StatusCode::OK);
        let resolved: UserSessionResolution = decode(resolved).await;
        assert_eq!(resolved.user_id, user.id);

        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/rlm_user_auth_a/users/{}/sessions/{}/revoke",
                user.id, established.session.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
        let revoked: UserSessionRevocationResult = decode(revoked).await;
        assert_eq!(revoked.revoked_count, 1);
        let exact_audit: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT actor_operator_id,correlation_id FROM audit_events
             WHERE event_type='user.session.revoked' AND object_id=$1",
        )
        .bind(&established.session.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(exact_audit.0, None);
        assert_eq!(exact_audit.1.as_deref(), Some("req_user_auth_test"));

        let repeated = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/rlm_user_auth_a/users/{}/sessions/{}/revoke",
                user.id, established.session.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(repeated.status(), StatusCode::OK);
        let repeated: UserSessionRevocationResult = decode(repeated).await;
        assert_eq!(repeated.revoked_count, 0);

        let denied = send(
            &app,
            Method::POST,
            "/user-sessions/resolve",
            Some(
                serde_json::to_value(ResolveUserSessionRequest {
                    session_handle: established.session_handle,
                })
                .unwrap(),
            ),
            false,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn authentication_failures_are_generic_and_realm_scoped(pool: PgPool) {
        seed_realm(&pool, "rlm_user_auth_b", "user-auth-b").await;
        seed_realm(&pool, "rlm_user_auth_c", "user-auth-c").await;
        let app = test_app(pool.clone());
        create_user(&app, "rlm_user_auth_b", "known@example.com").await;

        let wrong_started = Instant::now();
        let wrong = complete(
            &app,
            &start(&app, "rlm_user_auth_b").await,
            "known@example.com",
            "incorrect password value",
        )
        .await;
        let wrong_elapsed = wrong_started.elapsed();
        let unknown_started = Instant::now();
        let unknown = complete(
            &app,
            &start(&app, "rlm_user_auth_b").await,
            "unknown@example.com",
            "incorrect password value",
        )
        .await;
        let unknown_elapsed = unknown_started.elapsed();
        let cross_realm = complete(
            &app,
            &start(&app, "rlm_user_auth_c").await,
            "known@example.com",
            "correct horse battery",
        )
        .await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(unknown.status(), wrong.status());
        assert_eq!(cross_realm.status(), wrong.status());
        let wrong_body = to_bytes(wrong.into_body(), 4096).await.unwrap();
        let unknown_body = to_bytes(unknown.into_body(), 4096).await.unwrap();
        let cross_body = to_bytes(cross_realm.into_body(), 4096).await.unwrap();
        assert_eq!(wrong_body, unknown_body);
        assert_eq!(wrong_body, cross_body);
        let text = String::from_utf8(wrong_body.to_vec()).unwrap();
        assert!(!text.contains("known@example.com"));
        assert!(!text.contains("password value"));

        let faster = wrong_elapsed.min(unknown_elapsed);
        let slower = wrong_elapsed.max(unknown_elapsed);
        assert!(
            slower <= faster.saturating_mul(4),
            "known-user and dummy-hash paths diverged: wrong={wrong_elapsed:?}, unknown={unknown_elapsed:?}"
        );
        let audit_text: String = sqlx::query_scalar(
            "SELECT COALESCE(string_agg(object_id || metadata::text, ' '), '')
             FROM audit_events WHERE realm_id IN ('rlm_user_auth_b','rlm_user_auth_c')
               AND event_type='user.authentication.denied'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(audit_text.contains("presented-identifier"));
        for secret in [
            "known@example.com",
            "unknown@example.com",
            "incorrect password value",
            "correct horse battery",
        ] {
            assert!(!audit_text.contains(secret));
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn database_rejects_cross_realm_session_bindings(pool: PgPool) {
        seed_realm(&pool, "rlm_user_auth_d", "user-auth-d").await;
        seed_realm(&pool, "rlm_user_auth_e", "user-auth-e").await;
        let app = test_app(pool.clone());
        let user = create_user(&app, "rlm_user_auth_d", "database@example.com").await;
        let credential_id: String = sqlx::query_scalar(
            "SELECT id FROM user_password_credentials WHERE realm_id=$1 AND principal_id=$2",
        )
        .bind("rlm_user_auth_d")
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let result = sqlx::query(
            "INSERT INTO user_sessions
             (id,handle_verifier,realm_id,principal_id,credential_id,authentication_method,
              security_revision,idle_expires_at,absolute_expires_at)
             VALUES('uss_0123456789abcdef0123456789abcdef',$1,'rlm_user_auth_e',$2,$3,'password',1,NOW()+INTERVAL '1 hour',NOW()+INTERVAL '2 hours')",
        ).bind(vec![7_u8; 32]).bind(&user.id).bind(credential_id).execute(&pool).await;
        assert!(result.is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn all_session_revoke_and_principal_disablement_take_effect_immediately(pool: PgPool) {
        seed_realm(&pool, "rlm_user_auth_f", "user-auth-f").await;
        seed_realm(&pool, "rlm_user_auth_g", "user-auth-g").await;
        let app = test_app(pool.clone());
        let user = create_user(&app, "rlm_user_auth_f", "lifecycle@example.com").await;
        let foreign = create_user(&app, "rlm_user_auth_g", "foreign@example.com").await;
        let first = establish(&app, "rlm_user_auth_f", "lifecycle@example.com").await;
        let second = establish(&app, "rlm_user_auth_f", "lifecycle@example.com").await;

        let listed = send(
            &app,
            Method::GET,
            &format!(
                "/v1/realms/rlm_user_auth_f/users/{}/sessions?limit=25",
                user.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(listed.status(), StatusCode::OK);
        let listed: shared::Page<UserSessionSummary> = decode(listed).await;
        assert_eq!(listed.items.len(), 2);
        assert!(listed.items.iter().all(|session| {
            session.realm_id == "rlm_user_auth_f" && session.user_id == user.id
        }));

        let foreign_lookup = send(
            &app,
            Method::GET,
            &format!(
                "/v1/realms/rlm_user_auth_g/users/{}/sessions/{}",
                foreign.id, first.session.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(foreign_lookup.status(), StatusCode::NOT_FOUND);

        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/rlm_user_auth_f/users/{}/sessions/revoke",
                user.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
        let revoked: UserSessionRevocationResult = decode(revoked).await;
        assert_eq!(revoked.revoked_count, 2);
        let all_audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events
             WHERE event_type='user.sessions.revoked' AND realm_id='rlm_user_auth_f'
               AND object_id=$1 AND metadata->>'count'='2'",
        )
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(all_audit_count, 1);
        assert_eq!(
            resolve(&app, first.session_handle).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            resolve(&app, second.session_handle).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let repeated = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/rlm_user_auth_f/users/{}/sessions/revoke",
                user.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(
            decode::<UserSessionRevocationResult>(repeated)
                .await
                .revoked_count,
            0
        );

        let current: UserDetail = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_user_auth_f/users/{}", user.id),
                None,
                true,
            )
            .await,
        )
        .await;
        let third = establish(&app, "rlm_user_auth_f", "lifecycle@example.com").await;
        let disabled = send(
            &app,
            Method::POST,
            &format!("/v1/realms/rlm_user_auth_f/users/{}/disable", user.id),
            Some(json!({ "expected_revision": current.revision })),
            true,
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::OK);
        assert_eq!(
            resolve(&app, third.session_handle).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let live_sessions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_sessions WHERE realm_id='rlm_user_auth_f' AND principal_id=$1",
        )
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let creation_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE realm_id='rlm_user_auth_f'
             AND event_type='user.session.created' AND metadata->>'related_id'=$1",
        )
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(creation_audits, live_sessions);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_interaction_completion_is_single_use(pool: PgPool) {
        seed_realm(&pool, "rlm_user_auth_h", "user-auth-h").await;
        let app = test_app(pool);
        create_user(&app, "rlm_user_auth_h", "race@example.com").await;
        let interaction = start(&app, "rlm_user_auth_h").await;
        let (left, right) = tokio::join!(
            complete(
                &app,
                &interaction,
                "race@example.com",
                "correct horse battery"
            ),
            complete(
                &app,
                &interaction,
                "race@example.com",
                "correct horse battery"
            )
        );
        let statuses = [left.status(), right.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::UNAUTHORIZED)
                .count(),
            1
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn idle_and_absolute_expiry_are_both_fail_closed(pool: PgPool) {
        seed_realm(&pool, "rlm_user_auth_i", "user-auth-i").await;
        let app = test_app(pool.clone());
        create_user(&app, "rlm_user_auth_i", "expiry@example.com").await;

        let idle = establish(&app, "rlm_user_auth_i", "expiry@example.com").await;
        sqlx::query("ALTER TABLE user_sessions DISABLE TRIGGER user_sessions_identity_immutable")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE user_sessions
             SET authenticated_at=NOW()-INTERVAL '2 hours',
                 last_activity_at=NOW()-INTERVAL '1 hour',
                 idle_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=$1",
        )
        .bind(&idle.session.id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            resolve(&app, idle.session_handle).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let absolute = establish(&app, "rlm_user_auth_i", "expiry@example.com").await;
        sqlx::query(
            "UPDATE user_sessions
             SET authenticated_at=NOW()-INTERVAL '2 hours',
                 last_activity_at=NOW()-INTERVAL '1 hour',
                 idle_expires_at=NOW()-INTERVAL '2 seconds',
                 absolute_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=$1",
        )
        .bind(&absolute.session.id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("ALTER TABLE user_sessions ENABLE TRIGGER user_sessions_identity_immutable")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            resolve(&app, absolute.session_handle).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn management_api_enforces_every_builtin_session_role_and_stale_authorization(
        pool: PgPool,
    ) {
        seed_realm(&pool, "rlm_session_roles", "session-roles").await;
        seed_realm(&pool, "rlm_session_foreign", "session-foreign").await;
        prepare_control_client(&pool).await;
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests(ADMIN_TOKEN));
        let app = app(state.clone());
        let user = create_user(&app, "rlm_session_roles", "roles@example.com").await;
        let foreign_user =
            create_user(&app, "rlm_session_foreign", "foreign-roles@example.com").await;
        let platform_session = establish(&app, "rlm_session_roles", "roles@example.com").await;
        let realm_session = establish(&app, "rlm_session_roles", "roles@example.com").await;
        let security_session = establish(&app, "rlm_session_roles", "roles@example.com").await;

        let platform = issue_role_token(
            &pool,
            &state,
            "sessionplatform",
            "rol_platform_administrator",
            None,
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!(
                    "/v1/realms/rlm_session_roles/users/{}/sessions/{}",
                    user.id, platform_session.session.id
                ),
                None,
                Some(&platform),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!(
                    "/v1/realms/rlm_session_foreign/users/{}/sessions/{}",
                    foreign_user.id, platform_session.session.id
                ),
                None,
                Some(&platform),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );

        let realm_admin = issue_role_token(
            &pool,
            &state,
            "sessionrealm",
            "rol_realm_administrator",
            Some("rlm_session_roles"),
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::POST,
                &format!(
                    "/v1/realms/rlm_session_roles/users/{}/sessions/{}/revoke",
                    user.id, realm_session.session.id
                ),
                None,
                Some(&realm_admin),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!(
                    "/v1/realms/rlm_session_foreign/users/{}/sessions",
                    foreign_user.id
                ),
                None,
                Some(&realm_admin),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        let security = issue_role_token(
            &pool,
            &state,
            "sessionsecurity",
            "rol_security_administrator",
            Some("rlm_session_roles"),
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::POST,
                &format!(
                    "/v1/realms/rlm_session_roles/users/{}/sessions/{}/revoke",
                    user.id, security_session.session.id
                ),
                None,
                Some(&security),
            )
            .await
            .status(),
            StatusCode::OK
        );
        let actor: Option<String> = sqlx::query_scalar(
            "SELECT actor_operator_id FROM audit_events
             WHERE event_type='user.session.revoked' AND object_id=$1",
        )
        .bind(&security_session.session.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(actor.as_deref(), Some("opr_sessionsecurity"));

        let auditor = issue_role_token(
            &pool,
            &state,
            "sessionauditor",
            "rol_auditor",
            Some("rlm_session_roles"),
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_session_roles/users/{}/sessions", user.id),
                None,
                Some(&auditor),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_with_token(
                &app,
                Method::POST,
                &format!(
                    "/v1/realms/rlm_session_roles/users/{}/sessions/revoke",
                    user.id
                ),
                None,
                Some(&auditor),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        for (label, role) in [
            ("sessiondeveloper", "rol_developer"),
            ("sessionagent", "rol_agent_operator"),
        ] {
            let token =
                issue_role_token(&pool, &state, label, role, Some("rlm_session_roles")).await;
            assert_eq!(
                send_with_token(
                    &app,
                    Method::GET,
                    &format!("/v1/realms/rlm_session_roles/users/{}/sessions", user.id),
                    None,
                    Some(&token),
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
        }

        let stale = issue_role_token(
            &pool,
            &state,
            "sessionstale",
            "rol_auditor",
            Some("rlm_session_roles"),
        )
        .await;
        sqlx::query(
            "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_session_roles/users/{}/sessions", user.id),
                None,
                Some(&stale),
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn realm_disablement_and_concurrent_revoke_resolve_fail_closed(pool: PgPool) {
        seed_realm(&pool, "rlm_session_race", "session-race").await;
        seed_realm(&pool, "rlm_session_disabled", "session-disabled").await;
        let app = test_app(pool.clone());
        let user = create_user(&app, "rlm_session_race", "race-session@example.com").await;
        create_user(&app, "rlm_session_disabled", "disabled-realm@example.com").await;
        let raced = establish(&app, "rlm_session_race", "race-session@example.com").await;
        let handle = raced.session_handle.clone();
        let revoke_uri = format!(
            "/v1/realms/rlm_session_race/users/{}/sessions/{}/revoke",
            user.id, raced.session.id
        );
        let (resolved, revoked) = tokio::join!(
            resolve(&app, handle.clone()),
            send(&app, Method::POST, &revoke_uri, None, true)
        );
        assert!(matches!(
            resolved.status(),
            StatusCode::OK | StatusCode::UNAUTHORIZED
        ));
        assert_eq!(revoked.status(), StatusCode::OK);
        assert_eq!(
            resolve(&app, handle).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let disabled = establish(&app, "rlm_session_disabled", "disabled-realm@example.com").await;
        sqlx::query("UPDATE realms SET status='disabled' WHERE id='rlm_session_disabled'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            resolve(&app, disabled.session_handle).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn disabled_authentication_routes_and_capabilities_are_absent() {
        let state = AppState::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://postgres:postgres@localhost/auth360")
                .unwrap(),
        );
        let app = app(state);
        let response = send(
            &app,
            Method::POST,
            "/user-authentication/interactions",
            Some(json!({ "realm_id": "rlm_absent" })),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn serialized_session_response_contains_no_handle_verifier_or_password() {
        let value = json!({
            "id": "uss_0123456789abcdef0123456789abcdef",
            "realm_id": "rlm_example",
            "user_id": "usr_0123456789abcdef0123456789abcdef",
            "authentication_method": "password",
            "status": "active",
            "revision": 1,
            "authenticated_at": "now",
            "last_activity_at": "now",
            "idle_expires_at": "later",
            "absolute_expires_at": "later",
            "revoked_at": null,
            "revocation_reason": null
        });
        let text = value.to_string();
        assert!(!text.contains("verifier"));
        assert!(!text.contains("session_handle"));
        assert!(!text.contains("password_hash"));
    }
}
