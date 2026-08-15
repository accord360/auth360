use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};
use shared::{
    CompleteConsoleLoginRequest, ConsoleLoginStart, ConsoleSessionEstablished,
    ConsoleSessionResolution, ResolveConsoleSessionRequest, RevokeConsoleSessionRequest,
    SecretInput, StartConsoleLoginRequest, TokenRequest,
};
use sqlx::FromRow;
use url::Url;

use crate::{
    AppState,
    audit::{self, AuditActor, AuditEvent, AuditMetadata},
    domain::new_id,
    error::KernelError,
    operator::{random_secret, verifier},
    protocol::{authenticate_client, exchange_code, issue_console_access_token},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/operator-console/sessions/start", post(start))
        .route("/operator-console/sessions/complete", post(complete))
        .route("/operator-console/sessions/resolve", post(resolve))
        .route("/operator-console/sessions/revoke", post(revoke))
}

fn ensure_enabled(state: &AppState) -> Result<(), KernelError> {
    if state.security().operator_access_enabled
        && state.security().console_session_vault_enabled
        && state.security().console_session_key.is_some()
    {
        Ok(())
    } else {
        Err(KernelError::not_found("console session endpoint"))
    }
}

fn cipher(state: &AppState) -> Result<LessSafeKey, KernelError> {
    let key = state
        .security()
        .console_session_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("console session key is unavailable"))?;
    let key = UnboundKey::new(&AES_256_GCM, key.expose_to_crypto())
        .map_err(|_| KernelError::configuration("console session key is invalid"))?;
    Ok(LessSafeKey::new(key))
}

fn encrypt_pkce(
    state: &AppState,
    attempt_id: &str,
    verifier_value: &str,
) -> Result<(Vec<u8>, [u8; 12]), KernelError> {
    let mut nonce = [0_u8; 12];
    state.fill_random(&mut nonce)?;
    let mut ciphertext = verifier_value.as_bytes().to_vec();
    cipher(state)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(attempt_id.as_bytes()),
            &mut ciphertext,
        )
        .map_err(|_| KernelError::Internal)?;
    Ok((ciphertext, nonce))
}

fn decrypt_pkce(
    state: &AppState,
    attempt_id: &str,
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<String, KernelError> {
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| KernelError::Internal)?;
    let mut plaintext = ciphertext.to_vec();
    let plaintext = cipher(state)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(attempt_id.as_bytes()),
            &mut plaintext,
        )
        .map_err(|_| KernelError::unauthorized())?;
    String::from_utf8(plaintext.to_vec()).map_err(|_| KernelError::unauthorized())
}

fn validate_return_to(value: &str) -> Result<(), KernelError> {
    if value.is_empty()
        || value.len() > 512
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('\n')
        || value.contains('\r')
        || value.contains('\\')
    {
        return Err(KernelError::field_validation(
            "return_to",
            "return target must be an allowlisted local path",
        ));
    }
    let path = value.split(['?', '#']).next().unwrap_or(value);
    if path != "/"
        && path != "/console"
        && path != "/onboarding"
        && path != "/realms"
        && !path.starts_with("/realms/")
    {
        return Err(KernelError::field_validation(
            "return_to",
            "return target must be an allowlisted console path",
        ));
    }
    Ok(())
}

async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<StartConsoleLoginRequest>,
) -> Result<Json<ConsoleLoginStart>, KernelError> {
    ensure_enabled(&state)?;
    let client_id = authenticate_client(&state, &headers).await?;
    validate_return_to(&input.return_to)?;
    let state_value = input.state.0;
    let pkce = input.pkce_verifier.0;
    if !(16..=512).contains(&state_value.len())
        || !(43..=128).contains(&pkce.len())
        || !state_value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || !pkce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(KernelError::validation("invalid console login material"));
    }
    let realm_id = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    let issuer: Option<String> = sqlx::query_scalar(
        "SELECT r.issuer FROM realms r
         JOIN oauth_clients c ON c.realm_id=r.id
         JOIN client_redirect_uris u ON u.realm_id=c.realm_id AND u.client_id=c.id
         WHERE r.id=$1 AND r.status='active' AND c.id=$2 AND c.status='active'
           AND c.client_type='confidential' AND c.token_endpoint_auth_method='client_secret_basic'
           AND c.require_pkce=TRUE AND 'authorization_code'=ANY(c.grant_types)
           AND u.redirect_uri=$3",
    )
    .bind(realm_id)
    .bind(&client_id)
    .bind(&input.redirect_uri)
    .fetch_optional(state.db())
    .await?;
    let issuer = issuer.ok_or_else(KernelError::unauthorized)?;
    let recent: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM console_login_attempts
         WHERE client_id=$1 AND consumed_at IS NULL AND expires_at>NOW()
           AND created_at>NOW()-INTERVAL '1 minute'",
    )
    .bind(&client_id)
    .fetch_one(state.db())
    .await?;
    if recent >= 100 {
        return Err(KernelError::validation("console login rate exceeded"));
    }
    let attempt_id = new_id("cla");
    let pending_handle = random_secret(&state, "cla")?;
    let (pkce_ciphertext, pkce_nonce) = encrypt_pkce(&state, &attempt_id, &pkce)?;
    sqlx::query(
        "INSERT INTO console_login_attempts
         (id,handle_verifier,state_verifier,realm_id,client_id,redirect_uri,return_to,pkce_ciphertext,pkce_nonce,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW()+make_interval(secs=>$10))",
    )
    .bind(&attempt_id)
    .bind(verifier(&state, pending_handle.as_bytes())?)
    .bind(verifier(&state, state_value.as_bytes())?)
    .bind(realm_id)
    .bind(&client_id)
    .bind(&input.redirect_uri)
    .bind(&input.return_to)
    .bind(pkce_ciphertext)
    .bind(pkce_nonce.to_vec())
    .bind(i32::try_from(state.security().console_login_ttl_seconds).map_err(|_| KernelError::Internal)?)
    .execute(state.db())
    .await?;

    let mut authorization_url = Url::parse(&format!(
        "{}/oauth2/authorize",
        issuer.trim_end_matches('/')
    ))
    .map_err(|_| KernelError::configuration("control Realm issuer is invalid"))?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.as_bytes()));
    authorization_url
        .query_pairs_mut()
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &input.redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid auth360.management offline_access")
        .append_pair("state", &state_value)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(Json(ConsoleLoginStart {
        pending_handle: SecretInput(pending_handle),
        authorization_url: authorization_url.into(),
        expires_in: state.security().console_login_ttl_seconds,
    }))
}

#[derive(FromRow)]
struct PendingLoginRow {
    id: String,
    client_id: String,
    redirect_uri: String,
    return_to: String,
    pkce_ciphertext: Vec<u8>,
    pkce_nonce: Vec<u8>,
}

#[derive(FromRow)]
struct IssuedSessionRow {
    session_id: String,
    operator_id: String,
    realm_id: String,
    authorization_revision: i64,
    session_revision: i64,
    expires_at: DateTime<Utc>,
}

async fn complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CompleteConsoleLoginRequest>,
) -> Result<Json<ConsoleSessionEstablished>, KernelError> {
    ensure_enabled(&state)?;
    let client_id = authenticate_client(&state, &headers).await?;
    let pending_verifier = verifier(&state, input.pending_handle.0.as_bytes())?;
    let state_verifier = verifier(&state, input.state.0.as_bytes())?;
    let mut transaction = state.db().begin().await?;
    let pending = sqlx::query_as::<_, PendingLoginRow>(
        "SELECT id,client_id,redirect_uri,return_to,pkce_ciphertext,pkce_nonce
         FROM console_login_attempts
         WHERE handle_verifier=$1 AND state_verifier=$2 AND consumed_at IS NULL
           AND expires_at>NOW() FOR UPDATE",
    )
    .bind(pending_verifier)
    .bind(state_verifier)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::unauthorized)?;
    if pending.client_id != client_id {
        return Err(KernelError::unauthorized());
    }
    let pkce = decrypt_pkce(
        &state,
        &pending.id,
        &pending.pkce_ciphertext,
        &pending.pkce_nonce,
    )?;
    sqlx::query("DELETE FROM console_login_attempts WHERE id=$1")
        .bind(&pending.id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;

    let tokens = exchange_code(
        &state,
        &client_id,
        TokenRequest {
            grant_type: "authorization_code".into(),
            code: Some(input.code),
            redirect_uri: Some(pending.redirect_uri),
            code_verifier: Some(SecretInput(pkce)),
            refresh_token: None,
        },
    )
    .await?;
    let issued = sqlx::query_as::<_, IssuedSessionRow>(
        "SELECT t.session_id,t.operator_id,s.realm_id,t.authorization_revision,
                t.session_revision,s.expires_at
         FROM operator_access_tokens t JOIN operator_sessions s ON s.id=t.session_id
         WHERE t.token_verifier=$1 AND t.client_id=$2 AND t.expires_at>NOW()",
    )
    .bind(verifier(&state, tokens.access_token.0.as_bytes())?)
    .bind(&client_id)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(KernelError::unauthorized)?;
    let session_handle = random_secret(&state, "cbs")?;
    let csrf_token = random_secret(&state, "csrf")?;
    let vault_id = new_id("cbs");
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO console_bff_sessions
         (id,handle_verifier,csrf_verifier,operator_session_id,operator_id,realm_id,client_id,
          authorization_revision,session_revision,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,
                LEAST($10,NOW()+make_interval(secs=>$11))) RETURNING expires_at",
    )
    .bind(&vault_id)
    .bind(verifier(&state, session_handle.as_bytes())?)
    .bind(verifier(&state, csrf_token.as_bytes())?)
    .bind(&issued.session_id)
    .bind(&issued.operator_id)
    .bind(&issued.realm_id)
    .bind(&client_id)
    .bind(issued.authorization_revision)
    .bind(issued.session_revision)
    .bind(issued.expires_at)
    .bind(
        i32::try_from(state.security().console_session_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .fetch_one(state.db())
    .await?;
    Ok(Json(ConsoleSessionEstablished {
        session_handle: SecretInput(session_handle),
        csrf_token: SecretInput(csrf_token),
        return_to: pending.return_to,
        expires_at: expires_at.to_rfc3339(),
    }))
}

#[derive(FromRow)]
struct VaultSessionRow {
    operator_session_id: String,
    operator_id: String,
    client_id: String,
}

async fn resolve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ResolveConsoleSessionRequest>,
) -> Result<Json<ConsoleSessionResolution>, KernelError> {
    ensure_enabled(&state)?;
    let client_id = authenticate_client(&state, &headers).await?;
    let row = sqlx::query_as::<_, VaultSessionRow>(
        "SELECT b.operator_session_id,b.operator_id,b.client_id
         FROM console_bff_sessions b
         JOIN operator_sessions s ON s.id=b.operator_session_id
         JOIN operator_principals o ON o.id=b.operator_id
         JOIN authorization_state a ON a.singleton=TRUE
         WHERE b.handle_verifier=$1 AND b.client_id=$2 AND b.revoked_at IS NULL
           AND b.expires_at>NOW() AND s.revoked_at IS NULL AND s.expires_at>NOW()
           AND o.status='active' AND b.authorization_revision=s.authorization_revision
           AND b.authorization_revision=a.revision AND b.session_revision=s.revision",
    )
    .bind(verifier(&state, input.session_handle.0.as_bytes())?)
    .bind(&client_id)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(KernelError::unauthorized)?;
    let token = issue_console_access_token(
        &state,
        &row.operator_id,
        &row.operator_session_id,
        &row.client_id,
    )
    .await?;
    Ok(Json(ConsoleSessionResolution {
        access_token: token,
        token_type: "Bearer".into(),
        expires_in: state.security().console_access_token_ttl_seconds,
    }))
}

#[derive(FromRow)]
struct RevokeRow {
    id: String,
    operator_session_id: String,
    operator_id: String,
    realm_id: String,
    client_id: String,
}

async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<RevokeConsoleSessionRequest>,
) -> Result<Json<shared::LogoutResult>, KernelError> {
    ensure_enabled(&state)?;
    let client_id = authenticate_client(&state, &headers).await?;
    let mut transaction = state.db().begin().await?;
    let row = sqlx::query_as::<_, RevokeRow>(
        "SELECT id,operator_session_id,operator_id,realm_id,client_id
         FROM console_bff_sessions
         WHERE handle_verifier=$1 AND csrf_verifier=$2 AND client_id=$3
           AND revoked_at IS NULL AND expires_at>NOW() FOR UPDATE",
    )
    .bind(verifier(&state, input.session_handle.0.as_bytes())?)
    .bind(verifier(&state, input.csrf_token.0.as_bytes())?)
    .bind(&client_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::unauthorized)?;
    sqlx::query("UPDATE console_bff_sessions SET revoked_at=NOW() WHERE id=$1")
        .bind(&row.id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "UPDATE operator_sessions SET revoked_at=COALESCE(revoked_at,NOW()),revision=revision+1
         WHERE id=$1",
    )
    .bind(&row.operator_session_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE operator_refresh_families SET revoked_at=COALESCE(revoked_at,NOW())
         WHERE session_id=$1",
    )
    .bind(&row.operator_session_id)
    .execute(&mut *transaction)
    .await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &row.realm_id,
            event_type: "operator.console_session.revoked",
            object_type: "operator_session",
            object_id: &row.operator_session_id,
            metadata: AuditMetadata::default(),
        },
        AuditActor {
            operator_id: Some(&row.operator_id),
            session_id: Some(&row.operator_session_id),
            client_id: Some(&row.client_id),
            correlation_id: None,
            ..AuditActor::default()
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(shared::LogoutResult { logged_out: true }))
}

#[cfg(test)]
mod tests {
    use super::validate_return_to;

    #[test]
    fn return_targets_are_local_and_allowlisted() {
        assert!(validate_return_to("/").is_ok());
        assert!(validate_return_to("/console").is_ok());
        assert!(validate_return_to("/onboarding").is_ok());
        assert!(validate_return_to("/realms/rlm_example/clients").is_ok());
        assert!(validate_return_to("//attacker.example").is_err());
        assert!(validate_return_to("https://attacker.example").is_err());
        assert!(validate_return_to("/login").is_err());
    }
}
