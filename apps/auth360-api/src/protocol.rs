use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::{general_purpose::STANDARD, general_purpose::URL_SAFE_NO_PAD},
};
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use shared::{
    AuthenticateInteractionRequest, InteractionCompletion, OAuthErrorResponse, SecretInput,
    TokenRequest, TokenResponse,
};
use sqlx::FromRow;
use url::Url;

use crate::{
    AppState,
    audit::{self, AuditActor, AuditEvent, AuditMetadata},
    control::verify_client_secret,
    domain::new_id,
    error::KernelError,
    operator::{random_secret, verifier, verify_password},
};

const ALLOWED_SCOPES: &[&str] = &["openid", "auth360.management", "offline_access"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/realms/{slug}/oauth2/authorize", get(authorize))
        .route(
            "/realms/{slug}/oauth2/interactions/authenticate",
            post(authenticate_interaction),
        )
        .route("/realms/{slug}/oauth2/token", post(token))
        .route_layer(middleware::from_fn(no_store))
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

struct ProtocolError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
}

impl From<KernelError> for ProtocolError {
    fn from(error: KernelError) -> Self {
        match error {
            KernelError::Unauthorized(_) => Self {
                status: StatusCode::BAD_REQUEST,
                error: "invalid_grant",
                description: "the authorization grant is invalid",
            },
            KernelError::Validation { .. } => Self {
                status: StatusCode::BAD_REQUEST,
                error: "invalid_request",
                description: "the protocol request is invalid",
            },
            KernelError::NotFound(_) => Self {
                status: StatusCode::NOT_FOUND,
                error: "invalid_request",
                description: "the protocol endpoint is unavailable",
            },
            KernelError::Configuration(_) | KernelError::UnavailableCapability(_) => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                error: "temporarily_unavailable",
                description: "the authorization service is unavailable",
            },
            KernelError::Forbidden(_) | KernelError::Conflict { .. } | KernelError::Internal => {
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    error: "server_error",
                    description: "the authorization service could not complete the request",
                }
            }
        }
    }
}

impl From<sqlx::Error> for ProtocolError {
    fn from(error: sqlx::Error) -> Self {
        Self::from(KernelError::from(error))
    }
}

impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(OAuthErrorResponse {
                error: self.error.into(),
                error_description: Some(self.description.into()),
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
struct AuthorizationQuery {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
}

async fn authorize(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<AuthorizationQuery>,
) -> Result<Redirect, ProtocolError> {
    ensure_enabled(&state)?;
    ensure_control_slug(&state, &slug).await?;
    if query.response_type != "code"
        || query.code_challenge_method != "S256"
        || !(16..=512).contains(&query.state.len())
        || !(43..=128).contains(&query.code_challenge.len())
        || URL_SAFE_NO_PAD
            .decode(&query.code_challenge)
            .map_or(true, |bytes| bytes.len() != 32)
    {
        return Err(KernelError::validation("invalid authorization request").into());
    }
    let scopes = parse_scopes(&query.scope)?;
    let realm_id = control_realm(&state)?;
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM oauth_clients c JOIN client_redirect_uris r
         ON r.realm_id=c.realm_id AND r.client_id=c.id
         WHERE c.realm_id=$1 AND c.id=$2 AND c.status='active' AND c.client_type='confidential'
           AND c.token_endpoint_auth_method='client_secret_basic' AND r.redirect_uri=$3
           AND 'authorization_code'=ANY(c.grant_types) AND c.require_pkce=TRUE)",
    )
    .bind(realm_id)
    .bind(&query.client_id)
    .bind(&query.redirect_uri)
    .fetch_one(state.db())
    .await?;
    if !valid {
        return Err(KernelError::validation("invalid authorization request").into());
    }
    let pending_interactions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM oauth_authorization_interactions
         WHERE realm_id=$1 AND client_id=$2 AND consumed_at IS NULL
           AND expires_at>NOW() AND created_at>NOW()-INTERVAL '1 minute'",
    )
    .bind(realm_id)
    .bind(&query.client_id)
    .fetch_one(state.db())
    .await?;
    if pending_interactions >= 100 {
        return Err(KernelError::validation("authorization request rate exceeded").into());
    }
    let handle = random_secret(&state, "int")?;
    let handle_digest = verifier(&state, handle.as_bytes())?;
    let state_digest = Sha256::digest(query.state.as_bytes()).to_vec();
    sqlx::query(
        "INSERT INTO oauth_authorization_interactions
         (id,handle_verifier,realm_id,client_id,redirect_uri,state_digest,state_value,scopes,code_challenge,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW()+make_interval(secs=>$10))"
    ).bind(new_id("int")).bind(handle_digest).bind(realm_id).bind(&query.client_id)
        .bind(&query.redirect_uri).bind(state_digest).bind(&query.state).bind(&scopes)
        .bind(&query.code_challenge).bind(i32::try_from(state.security().authorization_code_ttl_seconds).map_err(|_| KernelError::Internal)?)
        .execute(state.db()).await?;
    let mut login = state
        .security()
        .console_login_url
        .clone()
        .ok_or_else(|| KernelError::configuration("console login URL is unavailable"))?;
    login.query_pairs_mut().append_pair("interaction", &handle);
    Ok(Redirect::to(login.as_str()))
}

fn parse_scopes(value: &str) -> Result<Vec<String>, KernelError> {
    let scopes: Vec<String> = value.split_ascii_whitespace().map(str::to_owned).collect();
    if scopes.is_empty()
        || scopes.len() > ALLOWED_SCOPES.len()
        || scopes
            .iter()
            .any(|scope| !ALLOWED_SCOPES.contains(&scope.as_str()))
    {
        return Err(KernelError::validation("unsupported authorization scope"));
    }
    Ok(scopes)
}

#[derive(FromRow)]
struct InteractionRow {
    id: String,
    realm_id: String,
    client_id: String,
    redirect_uri: String,
    state_value: String,
    scopes: Vec<String>,
    code_challenge: String,
}

#[derive(FromRow)]
struct CredentialRow {
    operator_id: String,
    password_hash: String,
}

async fn operator_credential(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    login: &str,
) -> Result<Option<CredentialRow>, KernelError> {
    Ok(sqlx::query_as::<_, CredentialRow>(
        "SELECT o.id AS operator_id,c.password_hash FROM operator_principals o JOIN operator_credentials c ON c.operator_id=o.id
         LEFT JOIN operator_email_identifiers e ON e.operator_id=o.id
         WHERE (o.login_name=$1 OR e.normalized_email=$1) AND o.status='active' AND c.status='active' AND c.revoked_at IS NULL
           AND (c.expires_at IS NULL OR c.expires_at>NOW())",
    )
    .bind(login)
    .fetch_optional(&mut **transaction)
    .await?)
}

async fn authenticate_interaction(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(input): Json<AuthenticateInteractionRequest>,
) -> Result<Json<InteractionCompletion>, ProtocolError> {
    ensure_enabled(&state)?;
    ensure_control_slug(&state, &slug).await?;
    let client_id = authenticate_client(&state, &headers).await?;
    let interaction_digest = verifier(&state, input.interaction.0.as_bytes())?;
    let login = input.login_name.trim().to_ascii_lowercase();
    throttle(&state, &login).await?;
    let mut transaction = state.db().begin().await?;
    let interaction = sqlx::query_as::<_, InteractionRow>(
        "SELECT id,realm_id,client_id,redirect_uri,state_value,scopes,code_challenge
         FROM oauth_authorization_interactions WHERE handle_verifier=$1 AND consumed_at IS NULL AND expires_at>NOW() FOR UPDATE"
    ).bind(interaction_digest).fetch_optional(&mut *transaction).await?.ok_or_else(KernelError::unauthorized)?;
    if interaction.client_id != client_id {
        return Err(KernelError::unauthorized().into());
    }
    let credential = operator_credential(&mut transaction, &login).await?;
    let dummy = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let valid = credential
        .as_ref()
        .is_some_and(|row| verify_password(&state, &input.password.0, &row.password_hash));
    if credential.is_none() {
        let _ = verify_password(&state, &input.password.0, dummy);
    }
    if !valid {
        record_failure(&state, &login).await?;
        audit::append_with_outcome(
            &mut transaction,
            AuditEvent {
                realm_id: &interaction.realm_id,
                event_type: "operator.authentication.denied",
                object_type: "operator_authentication",
                object_id: "presented-login",
                metadata: AuditMetadata::default(),
            },
            AuditActor {
                client_id: Some(&client_id),
                ..AuditActor::default()
            },
            "deny",
        )
        .await?;
        transaction.commit().await?;
        return Err(KernelError::unauthorized().into());
    }
    let operator_id = credential.expect("valid credential exists").operator_id;
    let auth_revision: i64 =
        sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
            .fetch_one(&mut *transaction)
            .await?;
    let session_id = new_id("ses");
    let session_secret = random_secret(&state, "ses")?;
    let session_verifier = verifier(&state, session_secret.as_bytes())?;
    sqlx::query(
        "INSERT INTO operator_sessions(id,operator_id,client_id,realm_id,session_verifier,authorization_revision,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,NOW()+make_interval(secs=>$7))"
    ).bind(&session_id).bind(&operator_id).bind(&client_id).bind(&interaction.realm_id).bind(session_verifier)
        .bind(auth_revision).bind(i32::try_from(state.security().session_ttl_seconds).map_err(|_| KernelError::Internal)?)
        .execute(&mut *transaction).await?;
    let code = random_secret(&state, "cod")?;
    sqlx::query(
        "INSERT INTO oauth_authorization_codes
         (id,code_verifier,operator_id,session_id,realm_id,client_id,redirect_uri,scopes,code_challenge,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW()+make_interval(secs=>$10))"
    ).bind(new_id("cod")).bind(verifier(&state, code.as_bytes())?).bind(&operator_id).bind(&session_id)
        .bind(&interaction.realm_id).bind(&client_id).bind(&interaction.redirect_uri).bind(&interaction.scopes)
        .bind(&interaction.code_challenge).bind(i32::try_from(state.security().authorization_code_ttl_seconds).map_err(|_| KernelError::Internal)?)
        .execute(&mut *transaction).await?;
    sqlx::query("UPDATE oauth_authorization_interactions SET consumed_at=NOW(),operator_id=$2,session_id=$3 WHERE id=$1")
        .bind(&interaction.id).bind(&operator_id).bind(&session_id).execute(&mut *transaction).await?;
    sqlx::query("UPDATE operator_credentials SET last_used_at=NOW() WHERE operator_id=$1 AND status='active'")
        .bind(&operator_id).execute(&mut *transaction).await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &interaction.realm_id,
            event_type: "operator.session.created",
            object_type: "operator_session",
            object_id: &session_id,
            metadata: AuditMetadata::default(),
        },
        AuditActor {
            operator_id: Some(&operator_id),
            session_id: Some(&session_id),
            client_id: Some(&client_id),
            correlation_id: None,
            ..AuditActor::default()
        },
    )
    .await?;
    transaction.commit().await?;
    clear_failures(&state, &login).await?;
    let mut redirect = Url::parse(&interaction.redirect_uri).map_err(|_| KernelError::Internal)?;
    redirect
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &interaction.state_value);
    Ok(Json(InteractionCompletion {
        redirect_uri: redirect.into(),
    }))
}

async fn throttle(state: &AppState, login: &str) -> Result<(), KernelError> {
    let login_fingerprint = verifier(state, login.as_bytes())?;
    let source_fingerprint = verifier(state, b"operator-interaction")?;
    let blocked: bool = sqlx::query_scalar(
        "SELECT COALESCE(blocked_until>NOW(),FALSE) FROM operator_auth_attempts WHERE login_fingerprint=$1 AND source_fingerprint=$2"
    ).bind(login_fingerprint).bind(source_fingerprint).fetch_optional(state.db()).await?.unwrap_or(false);
    if blocked {
        return Err(KernelError::unauthorized());
    }
    Ok(())
}

async fn record_failure(state: &AppState, login: &str) -> Result<(), KernelError> {
    sqlx::query(
        "INSERT INTO operator_auth_attempts(login_fingerprint,source_fingerprint,window_started_at,attempts)
         VALUES($1,$2,NOW(),1) ON CONFLICT(login_fingerprint,source_fingerprint) DO UPDATE SET
         attempts=CASE WHEN operator_auth_attempts.window_started_at<NOW()-INTERVAL '5 minutes' THEN 1 ELSE operator_auth_attempts.attempts+1 END,
         window_started_at=CASE WHEN operator_auth_attempts.window_started_at<NOW()-INTERVAL '5 minutes' THEN NOW() ELSE operator_auth_attempts.window_started_at END,
         blocked_until=CASE WHEN operator_auth_attempts.attempts+1>=5 THEN NOW()+INTERVAL '5 minutes' ELSE operator_auth_attempts.blocked_until END"
    ).bind(verifier(state, login.as_bytes())?).bind(verifier(state, b"operator-interaction")?).execute(state.db()).await?;
    Ok(())
}

async fn clear_failures(state: &AppState, login: &str) -> Result<(), KernelError> {
    sqlx::query(
        "DELETE FROM operator_auth_attempts WHERE login_fingerprint=$1 AND source_fingerprint=$2",
    )
    .bind(verifier(state, login.as_bytes())?)
    .bind(verifier(state, b"operator-interaction")?)
    .execute(state.db())
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct CodeRow {
    id: String,
    operator_id: String,
    session_id: String,
    client_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    code_challenge: String,
}

#[derive(FromRow)]
struct RefreshRow {
    id: String,
    family_id: String,
    session_id: String,
    operator_id: String,
    client_id: String,
    scopes: Vec<String>,
    expires_at: chrono::DateTime<Utc>,
    consumed_at: Option<chrono::DateTime<Utc>>,
}

async fn token(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(input): Form<TokenRequest>,
) -> Result<Response, ProtocolError> {
    ensure_enabled(&state)?;
    ensure_control_slug(&state, &slug).await?;
    let client_id = authenticate_client(&state, &headers).await?;
    match input.grant_type.as_str() {
        "authorization_code" => exchange_code(&state, &client_id, input)
            .await
            .map(|value| (StatusCode::OK, Json(value)).into_response())
            .map_err(Into::into),
        "refresh_token" => exchange_refresh(&state, &client_id, input)
            .await
            .map(|value| (StatusCode::OK, Json(value)).into_response())
            .map_err(Into::into),
        _ => Err(KernelError::validation("unsupported grant_type").into()),
    }
}

pub(crate) async fn exchange_code(
    state: &AppState,
    client_id: &str,
    input: TokenRequest,
) -> Result<TokenResponse, KernelError> {
    let code = input
        .code
        .ok_or_else(|| KernelError::validation("code is required"))?
        .0;
    let redirect_uri = input
        .redirect_uri
        .ok_or_else(|| KernelError::validation("redirect_uri is required"))?;
    let pkce = input
        .code_verifier
        .ok_or_else(|| KernelError::validation("code_verifier is required"))?
        .0;
    if !(43..=128).contains(&pkce.len()) {
        return Err(KernelError::validation("invalid code_verifier"));
    }
    let mut transaction = state.db().begin().await?;
    let row = sqlx::query_as::<_, CodeRow>(
        "SELECT id,operator_id,session_id,client_id,redirect_uri,scopes,code_challenge FROM oauth_authorization_codes
         WHERE code_verifier=$1 AND consumed_at IS NULL AND expires_at>NOW() FOR UPDATE"
    ).bind(verifier(state, code.as_bytes())?).fetch_optional(&mut *transaction).await?.ok_or_else(KernelError::unauthorized)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.as_bytes()));
    if row.client_id != client_id
        || row.redirect_uri != redirect_uri
        || !bool::from(subtle::ConstantTimeEq::ct_eq(
            challenge.as_bytes(),
            row.code_challenge.as_bytes(),
        ))
    {
        return Err(KernelError::unauthorized());
    }
    sqlx::query("UPDATE oauth_authorization_codes SET consumed_at=NOW() WHERE id=$1")
        .bind(&row.id)
        .execute(&mut *transaction)
        .await?;
    let response = issue_tokens(
        state,
        &mut transaction,
        &row.operator_id,
        &row.session_id,
        client_id,
        &row.scopes,
        None,
    )
    .await?;
    transaction.commit().await?;
    Ok(response)
}

async fn exchange_refresh(
    state: &AppState,
    client_id: &str,
    input: TokenRequest,
) -> Result<TokenResponse, KernelError> {
    let refresh = input
        .refresh_token
        .ok_or_else(|| KernelError::validation("refresh_token is required"))?
        .0;
    let mut transaction = state.db().begin().await?;
    let row = sqlx::query_as::<_, RefreshRow>(
        "SELECT t.id,t.family_id,f.session_id,f.operator_id,f.client_id,f.scopes,t.expires_at,t.consumed_at
         FROM operator_refresh_tokens t JOIN operator_refresh_families f ON f.id=t.family_id
         WHERE t.token_verifier=$1 FOR UPDATE OF t,f",
    )
    .bind(verifier(state, refresh.as_bytes())?)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::unauthorized)?;
    if row.client_id != client_id || row.expires_at <= Utc::now() {
        return Err(KernelError::unauthorized());
    }
    if row.consumed_at.is_some() {
        sqlx::query("UPDATE operator_refresh_families SET revoked_at=COALESCE(revoked_at,NOW()) WHERE id=$1").bind(&row.family_id).execute(&mut *transaction).await?;
        transaction.commit().await?;
        return Err(KernelError::unauthorized());
    }
    let active: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM operator_refresh_families f JOIN operator_sessions s ON s.id=f.session_id JOIN operator_principals o ON o.id=f.operator_id WHERE f.id=$1 AND f.revoked_at IS NULL AND f.expires_at>NOW() AND s.revoked_at IS NULL AND s.expires_at>NOW() AND o.status='active')")
        .bind(&row.family_id).fetch_one(&mut *transaction).await?;
    if !active {
        return Err(KernelError::unauthorized());
    }
    sqlx::query(
        "UPDATE operator_sessions s SET authorization_revision=a.revision, revision=s.revision+1
         FROM authorization_state a WHERE s.id=$1 AND a.singleton=TRUE",
    )
    .bind(&row.session_id)
    .execute(&mut *transaction)
    .await?;
    let response = issue_tokens(
        state,
        &mut transaction,
        &row.operator_id,
        &row.session_id,
        client_id,
        &row.scopes,
        Some((&row.id, &row.family_id)),
    )
    .await?;
    transaction.commit().await?;
    Ok(response)
}

async fn issue_tokens(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operator_id: &str,
    session_id: &str,
    client_id: &str,
    scopes: &[String],
    rotation: Option<(&str, &str)>,
) -> Result<TokenResponse, KernelError> {
    let (authorization_revision, session_revision): (i64,i64) = sqlx::query_as(
        "SELECT s.authorization_revision,s.revision FROM operator_sessions s JOIN authorization_state a ON a.singleton=TRUE
         WHERE s.id=$1 AND s.operator_id=$2 AND s.revoked_at IS NULL AND s.expires_at>NOW() AND s.authorization_revision=a.revision"
    ).bind(session_id).bind(operator_id).fetch_optional(&mut **transaction).await?.ok_or_else(KernelError::unauthorized)?;
    let access = random_secret(state, "atk")?;
    let refresh = random_secret(state, "rtk")?;
    let audience = state
        .security()
        .management_audience
        .as_deref()
        .ok_or_else(|| KernelError::configuration("management audience is unavailable"))?;
    sqlx::query(
        "INSERT INTO operator_access_tokens(id,token_verifier,session_id,operator_id,client_id,audience,authorization_revision,session_revision,scopes,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW()+make_interval(secs=>$10))"
    ).bind(new_id("atk")).bind(verifier(state, access.as_bytes())?).bind(session_id).bind(operator_id).bind(client_id).bind(audience)
        .bind(authorization_revision).bind(session_revision).bind(scopes).bind(i32::try_from(state.security().access_token_ttl_seconds).map_err(|_| KernelError::Internal)?)
        .execute(&mut **transaction).await?;
    let family_id = if let Some((old_token_id, family_id)) = rotation {
        let new_id_value = new_id("rtk");
        sqlx::query("INSERT INTO operator_refresh_tokens(id,family_id,token_verifier,expires_at) VALUES($1,$2,$3,NOW()+make_interval(secs=>$4))")
            .bind(&new_id_value).bind(family_id).bind(verifier(state, refresh.as_bytes())?).bind(i32::try_from(state.security().refresh_token_ttl_seconds).map_err(|_| KernelError::Internal)?)
            .execute(&mut **transaction).await?;
        sqlx::query("UPDATE operator_refresh_tokens SET consumed_at=NOW(),replacement_id=$2 WHERE id=$1 AND consumed_at IS NULL")
            .bind(old_token_id).bind(new_id_value).execute(&mut **transaction).await?;
        family_id.to_owned()
    } else {
        let family_id = new_id("rfm");
        sqlx::query("INSERT INTO operator_refresh_families(id,session_id,operator_id,client_id,scopes,expires_at) VALUES($1,$2,$3,$4,$5,NOW()+make_interval(secs=>$6))")
            .bind(&family_id).bind(session_id).bind(operator_id).bind(client_id).bind(scopes).bind(i32::try_from(state.security().refresh_token_ttl_seconds).map_err(|_| KernelError::Internal)?)
            .execute(&mut **transaction).await?;
        sqlx::query("INSERT INTO operator_refresh_tokens(id,family_id,token_verifier,expires_at) VALUES($1,$2,$3,NOW()+make_interval(secs=>$4))")
            .bind(new_id("rtk")).bind(&family_id).bind(verifier(state, refresh.as_bytes())?).bind(i32::try_from(state.security().refresh_token_ttl_seconds).map_err(|_| KernelError::Internal)?)
            .execute(&mut **transaction).await?;
        family_id
    };
    let _ = family_id;
    Ok(TokenResponse {
        access_token: SecretInput(access),
        token_type: "Bearer".into(),
        expires_in: state.security().access_token_ttl_seconds,
        refresh_token: SecretInput(refresh),
        scope: scopes.join(" "),
    })
}

pub(crate) async fn issue_console_access_token(
    state: &AppState,
    operator_id: &str,
    session_id: &str,
    client_id: &str,
) -> Result<SecretInput, KernelError> {
    let mut transaction = state.db().begin().await?;
    let (authorization_revision, session_revision): (i64, i64) = sqlx::query_as(
        "SELECT s.authorization_revision,s.revision
         FROM operator_sessions s
         JOIN operator_principals o ON o.id=s.operator_id
         JOIN authorization_state a ON a.singleton=TRUE
         WHERE s.id=$1 AND s.operator_id=$2 AND s.client_id=$3
           AND s.revoked_at IS NULL AND s.expires_at>NOW() AND o.status='active'
           AND s.authorization_revision=a.revision",
    )
    .bind(session_id)
    .bind(operator_id)
    .bind(client_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::unauthorized)?;
    let access = random_secret(state, "atk")?;
    let audience = state
        .security()
        .management_audience
        .as_deref()
        .ok_or_else(|| KernelError::configuration("management audience is unavailable"))?;
    sqlx::query(
        "INSERT INTO operator_access_tokens
         (id,token_verifier,session_id,operator_id,client_id,audience,authorization_revision,session_revision,scopes,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,ARRAY['auth360.management'],NOW()+make_interval(secs=>$9))",
    )
    .bind(new_id("atk"))
    .bind(verifier(state, access.as_bytes())?)
    .bind(session_id)
    .bind(operator_id)
    .bind(client_id)
    .bind(audience)
    .bind(authorization_revision)
    .bind(session_revision)
    .bind(
        i32::try_from(state.security().console_access_token_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(SecretInput(access))
}

pub(crate) async fn authenticate_client(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, KernelError> {
    let encoded = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .ok_or_else(KernelError::unauthorized)?;
    let decoded = STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(KernelError::unauthorized)?;
    let (client_id, secret) = decoded
        .split_once(':')
        .ok_or_else(KernelError::unauthorized)?;
    let realm_id = control_realm(state)?;
    let credential_client: Option<String> = secret.split_once('.').map(|(credential_id,_)| credential_id).map(|credential_id| async move {
        sqlx::query_scalar("SELECT client_id FROM client_credentials WHERE realm_id=$1 AND id=$2 AND status='active' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW())")
            .bind(realm_id).bind(credential_id).fetch_optional(state.db()).await
    }).ok_or_else(KernelError::unauthorized)?.await?;
    if credential_client.as_deref() != Some(client_id)
        || !verify_client_secret(state, realm_id, secret).await?
    {
        return Err(KernelError::unauthorized());
    }
    Ok(client_id.to_owned())
}

fn ensure_enabled(state: &AppState) -> Result<(), KernelError> {
    if state.security().operator_access_enabled {
        Ok(())
    } else {
        Err(KernelError::not_found("OAuth endpoint"))
    }
}

fn control_realm(state: &AppState) -> Result<&str, KernelError> {
    state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))
}

async fn ensure_control_slug(state: &AppState, slug: &str) -> Result<(), KernelError> {
    let realm_id = control_realm(state)?;
    let matches: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1 AND slug=$2 AND status='active')",
    )
    .bind(realm_id)
    .bind(slug)
    .fetch_one(state.db())
    .await?;
    if matches {
        Ok(())
    } else {
        Err(KernelError::not_found("OAuth endpoint"))
    }
}

#[cfg(test)]
mod tests {
    #[sqlx::test(migrations = "./migrations")]
    async fn active_operator_credentials_resolve_by_verified_email_or_legacy_login(
        pool: sqlx::PgPool,
    ) {
        for (id, login, email) in [
            ("opr_legacy", "legacy.login", None),
            ("opr_email", "customer-login", Some("customer@example.com")),
        ] {
            sqlx::query(
                "INSERT INTO operator_principals(id,login_name,display_name) VALUES($1,$2,$2)",
            )
            .bind(id)
            .bind(login)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO operator_credentials(id,operator_id,password_hash) VALUES($1,$2,'$argon2id$test')")
                .bind(format!("ocd_{login}" )).bind(id).execute(&pool).await.unwrap();
            if let Some(email) = email {
                sqlx::query("INSERT INTO operator_email_identifiers(id,operator_id,normalized_email,verified_at) VALUES('oei_customer',$1,$2,NOW())")
                    .bind(id).bind(email).execute(&pool).await.unwrap();
            }
        }
        let mut transaction = pool.begin().await.unwrap();
        assert_eq!(
            super::operator_credential(&mut transaction, "legacy.login")
                .await
                .unwrap()
                .unwrap()
                .operator_id,
            "opr_legacy"
        );
        assert_eq!(
            super::operator_credential(&mut transaction, "customer@example.com")
                .await
                .unwrap()
                .unwrap()
                .operator_id,
            "opr_email"
        );
        assert!(
            super::operator_credential(&mut transaction, "unknown@example.com")
                .await
                .unwrap()
                .is_none()
        );
    }
}
