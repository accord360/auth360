//! The OAuth 2.1 authorization-code flow: authorization, hosted login, consent, and tokens.
//!
//! Everything here is Realm-local. The Realm is resolved from the routed issuer, never from a
//! parameter the client supplies, so a request cannot name the Realm it would like to be
//! authorized against.
//!
//! No secret is stored. The interaction handle, the authorization code, and every refresh token
//! are returned once and kept only as keyed digests, so a database read cannot resume an
//! authorization, redeem a code, or refresh a token.
//!
//! Three rules shape the flow:
//!
//!   * **Server-held state wins.** The redirect URI, the scopes, the Client, and the subject are
//!     read from the interaction the server created, never re-read from a later request. A browser
//!     that changes them changes nothing.
//!   * **S256 only.** `plain` is not representable in the schema or here, so a PKCE downgrade
//!     cannot be requested and therefore cannot be honoured by mistake.
//!   * **Replay revokes the lineage.** Presenting a consumed refresh token means it leaked, so the
//!     whole family dies rather than only the token presented.
//!
//! Issuance is reachable only after the identity-plane cutover and realm protocol-readiness gate
//! both pass. Discovery and every state-changing OAuth entrypoint consult the same gate.
#![allow(dead_code)]

use axum::{
    Form, Json, Router,
    extract::{Path, Query, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ring::digest;
use sha2::Sha256;
use shared::SecretInput;

use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    discovery::protocol_issuance_ready,
    domain::new_id,
    error::KernelError,
    plane_audit::{self, AuditActor, AuditEvent, AuditOutcome, AuditPlane, AuditTarget},
    realm_authentication::{create_verified_session, session_cookie, verify_password},
};

const DEFAULT_INTERACTION_TTL_SECONDS: i32 = 600;
const DEFAULT_CODE_TTL_SECONDS: i32 = 60;
const DEFAULT_ACCESS_TTL_SECONDS: i64 = 900;
const DEFAULT_REFRESH_TTL_SECONDS: i32 = 1_209_600;

pub(crate) fn public_router() -> Router<AppState> {
    Router::new()
        .route("/realms/{realm_slug}/oauth/authorize", get(authorize))
        .route("/realms/{realm_slug}/oauth/token", post(token))
        .route("/oauth/interaction/{handle}", get(interaction_view))
        .route("/oauth/interaction/{handle}/login", post(interaction_login))
        .route(
            "/oauth/interaction/{handle}/consent",
            post(interaction_consent),
        )
}

#[derive(sqlx::FromRow)]
struct EligibleClient {
    id: String,
    client_type: String,
    token_endpoint_auth_method: String,
    grant_types: Vec<String>,
    require_pkce: bool,
}

async fn active_realm_id(
    executor: &sqlx::PgPool,
    slug: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM realms WHERE slug=$1 AND status='active'")
        .bind(slug)
        .fetch_optional(executor)
        .await
}

fn bounded_ttl(
    security: &serde_json::Value,
    key: &str,
    default: i32,
    minimum: i32,
    maximum: i32,
) -> i32 {
    security
        .get(key)
        .and_then(serde_json::Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .filter(|value| (minimum..=maximum).contains(value))
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// An OAuth error, rendered as the specification requires rather than as a kernel error.
///
/// Errors never reflect an untrusted redirect. A request whose Client or redirect URI could not be
/// validated is answered directly, because redirecting to an unvalidated URI is how an open
/// redirect is built.
#[derive(Debug)]
pub(crate) struct OAuthError {
    code: &'static str,
    status: StatusCode,
    /// Present only when the redirect URI was validated against a registered one.
    redirect: Option<(String, String)>,
}

impl OAuthError {
    fn direct(code: &'static str, status: StatusCode) -> Self {
        Self {
            code,
            status,
            redirect: None,
        }
    }

    fn redirected(code: &'static str, redirect_uri: &str, state: &str) -> Self {
        Self {
            code,
            status: StatusCode::FOUND,
            redirect: Some((redirect_uri.to_owned(), state.to_owned())),
        }
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

        match self.redirect {
            Some((uri, state)) => {
                let separator = if uri.contains('?') { '&' } else { '?' };
                let location = format!(
                    "{uri}{separator}error={}&state={}",
                    self.code,
                    urlencoding_encode(&state)
                );
                match HeaderValue::from_str(&location) {
                    Ok(value) => {
                        headers.insert(header::LOCATION, value);
                        (StatusCode::FOUND, headers).into_response()
                    }
                    Err(_) => (StatusCode::BAD_REQUEST, headers).into_response(),
                }
            }
            None => (
                self.status,
                headers,
                Json(serde_json::json!({ "error": self.code })),
            )
                .into_response(),
        }
    }
}

/// Percent-encodes the few characters that would otherwise break out of a query parameter.
fn urlencoding_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn valid_pkce_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
            )
        })
}

fn valid_s256_challenge(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: String,
    code_challenge: String,
    code_challenge_method: String,
}

fn realm_key(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .realm_session_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Realm session key is unavailable"))
}

fn interaction_verifier(state: &AppState, handle: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        realm_key(state)?,
        AuthPlane::Application,
        DigestPurpose::AuthorizationInteraction,
        handle.as_bytes(),
    )
}

fn code_verifier_digest(state: &AppState, code: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        realm_key(state)?,
        AuthPlane::Application,
        DigestPurpose::AuthorizationCode,
        code.as_bytes(),
    )
}

fn refresh_verifier(state: &AppState, token: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        realm_key(state)?,
        AuthPlane::Application,
        DigestPurpose::RefreshToken,
        token.as_bytes(),
    )
}

/// Begins an authorization: validates everything, then creates one interaction.
///
/// Validation order is deliberate. The Client and redirect URI are established first, because
/// until they are, there is nowhere safe to send an error — every later failure can redirect, and
/// every earlier one must not.
async fn authorize(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Response, OAuthError> {
    let realm_id = active_realm_id(state.db(), &realm_slug)
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or_else(|| {
            // A request for an unknown Realm is not an OAuth error about a Client; it is a request to
            // an authorization server that does not exist.
            OAuthError::direct("invalid_request", StatusCode::NOT_FOUND)
        })?;
    require_protocol_issuance_ready(&state, &realm_id).await?;

    let client: Option<EligibleClient> = sqlx::query_as(
        "SELECT id, client_type, token_endpoint_auth_method, grant_types, require_pkce
         FROM oauth_clients WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&query.client_id)
    .fetch_optional(state.db())
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let client =
        client.ok_or_else(|| OAuthError::direct("unauthorized_client", StatusCode::BAD_REQUEST))?;
    let supported_auth = matches!(
        (
            client.client_type.as_str(),
            client.token_endpoint_auth_method.as_str()
        ),
        ("public", "none") | ("confidential", "client_secret_basic")
    );
    if !client.require_pkce
        || !supported_auth
        || !client
            .grant_types
            .iter()
            .any(|grant| grant == "authorization_code")
        || !client
            .grant_types
            .iter()
            .any(|grant| grant == "refresh_token")
    {
        return Err(OAuthError::direct(
            "unauthorized_client",
            StatusCode::BAD_REQUEST,
        ));
    }
    let client_id = client.id;
    let security: serde_json::Value =
        sqlx::query_scalar("SELECT security_config FROM realms WHERE id=$1")
            .bind(&realm_id)
            .fetch_one(state.db())
            .await
            .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let interaction_ttl = bounded_ttl(
        &security,
        "authorization_interaction_ttl_seconds",
        DEFAULT_INTERACTION_TTL_SECONDS,
        60,
        3_600,
    );

    // Exact string equality against a registered URI. No prefix matching, no normalisation: those
    // are how a redirect that "looks registered" gets accepted.
    let registered: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM client_redirect_uris
            WHERE realm_id=$1 AND client_id=$2 AND redirect_uri=$3
         )",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&query.redirect_uri)
    .fetch_one(state.db())
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    if !registered {
        // Answered directly. Redirecting an unvalidated URI is exactly the open redirect this
        // check exists to prevent.
        return Err(OAuthError::direct(
            "invalid_request",
            StatusCode::BAD_REQUEST,
        ));
    }

    // From here on the redirect URI is trusted, so failures can be reported to the client.
    let redirect =
        |code: &'static str| OAuthError::redirected(code, &query.redirect_uri, &query.state);

    if query.response_type != "code" {
        return Err(redirect("unsupported_response_type"));
    }
    if query.code_challenge_method != "S256" {
        return Err(redirect("invalid_request"));
    }
    if !valid_s256_challenge(&query.code_challenge) {
        return Err(redirect("invalid_request"));
    }

    // Every requested scope must be allowed for this Client. A request for more than the Client
    // may ever have is refused rather than silently narrowed, so a misconfigured client fails
    // loudly instead of receiving a token that does less than it asked for.
    let requested: Vec<String> = query
        .scope
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut unique = std::collections::BTreeSet::new();
    if requested.iter().any(|scope| !unique.insert(scope.clone())) {
        return Err(redirect("invalid_scope"));
    }
    if !requested.is_empty() {
        let allowed: Vec<String> = sqlx::query_scalar(
            "SELECT s.name FROM client_scope_mappings m
             JOIN scopes s ON s.realm_id = m.realm_id AND s.id = m.scope_id
             JOIN resource_servers r
               ON r.realm_id=s.realm_id AND r.id=s.resource_server_id AND r.status='active'
             WHERE m.realm_id=$1 AND m.client_id=$2",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .fetch_all(state.db())
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
        if !requested.iter().all(|scope| allowed.contains(scope)) {
            return Err(redirect("invalid_scope"));
        }
    }

    let handle = generate_handle(&mut |buf| state.fill_random(buf), "aix")
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let verifier = interaction_verifier(&state, &handle)
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;

    let interaction_id = new_id("aix");
    let requested_scope = requested.join(" ");
    let mut transaction = state
        .db()
        .begin()
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    sqlx::query(
        "INSERT INTO authorization_interactions(
            id, realm_id, client_id, handle_verifier, redirect_uri, requested_scope, client_state,
            code_challenge, code_challenge_method, stage, expires_at
         ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, 'S256', 'awaiting_login',
                  NOW()+make_interval(secs=>$9))",
    )
    .bind(&interaction_id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(verifier)
    .bind(&query.redirect_uri)
    .bind(&requested_scope)
    .bind(&query.state)
    .bind(&query.code_challenge)
    .bind(interaction_ttl)
    .execute(&mut *transaction)
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;

    plane_audit::append(
        &mut transaction,
        AuditActor::Anonymous(AuditPlane::Application),
        AuditEvent::new(
            "authorization.started",
            AuditTarget::new("authorization_interaction", &interaction_id)
                .in_realm(&realm_id)
                .for_client(&client_id),
        ),
    )
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    transaction
        .commit()
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;

    // The browser is sent to the hosted login page carrying only the opaque handle.
    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    url.set_path("/login");
    url.query_pairs_mut().append_pair("interaction", &handle);

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::LOCATION,
        HeaderValue::from_str(url.as_str())
            .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?,
    );
    Ok((StatusCode::FOUND, headers).into_response())
}

// ---------------------------------------------------------------------------
// Hosted login and consent
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct InteractionRow {
    id: String,
    realm_id: String,
    client_id: String,
    redirect_uri: String,
    requested_scope: String,
    client_state: String,
    code_challenge: String,
    stage: String,
    realm_user_id: Option<String>,
    realm_user_session_id: Option<String>,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
}

async fn load_interaction(
    executor: &mut sqlx::PgConnection,
    state: &AppState,
    handle: &str,
) -> Result<InteractionRow, KernelError> {
    let verifier = interaction_verifier(state, handle)?;
    let row: Option<InteractionRow> = sqlx::query_as(
        "SELECT id, realm_id, client_id, redirect_uri, requested_scope, client_state,
                code_challenge, stage, realm_user_id, realm_user_session_id, expires_at, consumed_at
         FROM authorization_interactions
         WHERE handle_verifier=$1
         FOR UPDATE",
    )
    .bind(verifier)
    .fetch_optional(&mut *executor)
    .await?;

    // Unknown, spent, and expired are one answer: an interaction handle is a capability, and
    // distinguishing them tells a prober which handles ever existed.
    let row = row.ok_or_else(KernelError::unauthorized)?;
    if row.consumed_at.is_some() || row.expires_at <= state.now() || row.stage == "denied" {
        return Err(KernelError::unauthorized());
    }
    Ok(row)
}

/// Rechecks the mutable pieces of authorization before advancing an interaction.
///
/// Client lifecycle, scope configuration, and Client access can all change while a browser sits
/// on hosted login or consent. The interaction binds the immutable request values, while this
/// check makes revocation take effect without waiting for the interaction to expire.
async fn require_interaction_eligibility(
    executor: &mut sqlx::PgConnection,
    interaction: &InteractionRow,
    realm_user_id: &str,
) -> Result<(), KernelError> {
    let client_eligible: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM oauth_clients
            WHERE realm_id=$1 AND id=$2 AND status='active' AND require_pkce
              AND grant_types @> ARRAY['authorization_code','refresh_token']::TEXT[]
              AND ((client_type='public' AND token_endpoint_auth_method='none')
                OR (client_type='confidential'
                    AND token_endpoint_auth_method='client_secret_basic'))
         )",
    )
    .bind(&interaction.realm_id)
    .bind(&interaction.client_id)
    .fetch_one(&mut *executor)
    .await?;

    let requested: Vec<String> = interaction
        .requested_scope
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let scopes_still_allowed = if requested.is_empty() {
        true
    } else {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT s.name)
             FROM client_scope_mappings m
             JOIN scopes s ON s.realm_id=m.realm_id AND s.id=m.scope_id
             JOIN resource_servers r
               ON r.realm_id=s.realm_id AND r.id=s.resource_server_id AND r.status='active'
             WHERE m.realm_id=$1 AND m.client_id=$2 AND s.name=ANY($3)",
        )
        .bind(&interaction.realm_id)
        .bind(&interaction.client_id)
        .bind(&requested)
        .fetch_one(&mut *executor)
        .await?;
        count == requested.len() as i64
    };

    let access = crate::client_access::resolve(
        executor,
        &interaction.realm_id,
        &interaction.client_id,
        realm_user_id,
    )
    .await?;
    if client_eligible && scopes_still_allowed && access.has_access {
        Ok(())
    } else {
        Err(KernelError::invalid_credentials())
    }
}

#[derive(Debug, serde::Serialize)]
struct InteractionView {
    stage: String,
    client_name: String,
    /// Scope names and their descriptions, which is all the consent screen may show. No Client
    /// secret, no redirect URI, no interaction identifier.
    scopes: Vec<ScopeView>,
}

#[derive(Debug, serde::Serialize)]
struct ScopeView {
    name: String,
    description: String,
}

/// The display-safe view of an interaction, for the hosted login and consent pages.
async fn interaction_view(
    State(state): State<AppState>,
    Path(handle): Path<String>,
) -> Result<(HeaderMap, Json<InteractionView>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let interaction = load_interaction(&mut transaction, &state, &handle).await?;

    let client_name: String = sqlx::query_scalar("SELECT name FROM oauth_clients WHERE id=$1")
        .bind(&interaction.client_id)
        .fetch_one(&mut *transaction)
        .await?;

    let requested: Vec<String> = interaction
        .requested_scope
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let scopes: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, description FROM scopes
         WHERE realm_id=$1 AND name = ANY($2) ORDER BY name",
    )
    .bind(&interaction.realm_id)
    .bind(&requested)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((
        headers,
        Json(InteractionView {
            stage: interaction.stage,
            client_name,
            scopes: scopes
                .into_iter()
                .map(|(name, description)| ScopeView { name, description })
                .collect(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InteractionLoginRequest {
    email: String,
    password: SecretInput,
}

#[derive(Debug, serde::Serialize)]
struct InteractionLoginResult {
    stage: String,
}

/// Hosted login: authenticates a Realm User against the interaction's own Realm.
///
/// The Realm comes from the interaction, not from the request, so a credential is always checked
/// against the Realm the authorization was started for. A management credential fails here exactly
/// as a wrong password does.
async fn interaction_login(
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Json(input): Json<InteractionLoginRequest>,
) -> Result<(HeaderMap, Json<InteractionLoginResult>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let interaction = load_interaction(&mut transaction, &state, &handle).await?;
    if interaction.stage != "awaiting_login" {
        return Err(KernelError::unauthorized());
    }

    let admitted = verify_password(
        &state,
        &interaction.realm_id,
        &input.email,
        &input.password.0,
    )
    .await?;
    require_interaction_eligibility(&mut transaction, &interaction, &admitted.realm_user_id)
        .await?;

    // A Realm session, exactly as an ordinary login would produce. The interaction binds to it, so
    // revoking the session before the code is exchanged stops the token.
    let (session_handle, session_id, _expires_at) =
        create_verified_session(&state, &mut transaction, &interaction.realm_id, &admitted).await?;

    // The stage advances on the server's own row. A browser cannot skip login by claiming to have
    // done it, because nothing it sends names the stage.
    sqlx::query(
        "UPDATE authorization_interactions
         SET stage='awaiting_consent', realm_user_id=$2, realm_user_session_id=$3, updated_at=NOW()
         WHERE id=$1",
    )
    .bind(&interaction.id)
    .bind(&admitted.realm_user_id)
    .bind(&session_id)
    .execute(&mut *transaction)
    .await?;

    plane_audit::append(
        &mut transaction,
        AuditActor::realm_session(
            &admitted.realm_user_id,
            Some(&session_id),
            &interaction.realm_id,
        ),
        AuditEvent::new(
            "hosted_login.succeeded",
            AuditTarget::new("authorization_interaction", &interaction.id)
                .in_realm(&interaction.realm_id)
                .for_client(&interaction.client_id),
        ),
    )
    .await?;
    transaction.commit().await?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::SET_COOKIE, session_cookie(&state, &session_handle)?);
    Ok((
        headers,
        Json(InteractionLoginResult {
            stage: "awaiting_consent".to_owned(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentRequest {
    approve: bool,
}

#[derive(Debug, serde::Serialize)]
struct ConsentResult {
    redirect_to: String,
}

/// Records a consent decision and completes or denies the interaction.
///
/// The approved scopes are the interaction's own requested set, not anything this request carries:
/// a User approves what they were shown, and the request says only whether they approved it.
async fn interaction_consent(
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Json(input): Json<ConsentRequest>,
) -> Result<(HeaderMap, Json<ConsentResult>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let interaction = load_interaction(&mut transaction, &state, &handle).await?;
    if interaction.stage != "awaiting_consent" {
        return Err(KernelError::unauthorized());
    }
    let realm_user_id = interaction
        .realm_user_id
        .clone()
        .ok_or_else(KernelError::unauthorized)?;
    let session_id = interaction
        .realm_user_session_id
        .clone()
        .ok_or_else(KernelError::unauthorized)?;
    require_live_session(&mut transaction, &state, &interaction.realm_id, &session_id).await?;
    require_interaction_eligibility(&mut transaction, &interaction, &realm_user_id).await?;

    let scopes: Vec<String> = interaction
        .requested_scope
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let security: serde_json::Value =
        sqlx::query_scalar("SELECT security_config FROM realms WHERE id=$1")
            .bind(&interaction.realm_id)
            .fetch_one(&mut *transaction)
            .await?;
    let code_ttl = bounded_ttl(
        &security,
        "authorization_code_ttl_seconds",
        DEFAULT_CODE_TTL_SECONDS,
        30,
        300,
    );

    let decision = if input.approve { "approve" } else { "deny" };
    sqlx::query(
        "INSERT INTO consent_decisions(
            id, realm_id, client_id, realm_user_id, decision, scopes
         ) VALUES($1, $2, $3, $4, $5, $6)
         ON CONFLICT (realm_id, client_id, realm_user_id) WHERE revoked_at IS NULL
         DO UPDATE SET decision=EXCLUDED.decision, scopes=EXCLUDED.scopes, decided_at=NOW()",
    )
    .bind(new_id("cnd"))
    .bind(&interaction.realm_id)
    .bind(&interaction.client_id)
    .bind(&realm_user_id)
    .bind(decision)
    .bind(&scopes)
    .execute(&mut *transaction)
    .await?;

    let redirect_to = if input.approve {
        let code = generate_handle(&mut |buf| state.fill_random(buf), "azc")?;
        let digest = code_verifier_digest(&state, &code)?;
        sqlx::query(
            "INSERT INTO authorization_codes(
                id, realm_id, client_id, realm_user_id, realm_user_session_id,
                code_verifier_digest, redirect_uri, code_challenge, code_challenge_method,
                scopes, expires_at
             ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, 'S256', $9,
                      NOW()+make_interval(secs=>$10))",
        )
        .bind(new_id("azc"))
        .bind(&interaction.realm_id)
        .bind(&interaction.client_id)
        .bind(&realm_user_id)
        .bind(&session_id)
        .bind(digest)
        .bind(&interaction.redirect_uri)
        .bind(&interaction.code_challenge)
        .bind(&scopes)
        .bind(code_ttl)
        .execute(&mut *transaction)
        .await?;

        sqlx::query(
            "UPDATE authorization_interactions
             SET stage='completed', consumed_at=NOW(), updated_at=NOW() WHERE id=$1",
        )
        .bind(&interaction.id)
        .execute(&mut *transaction)
        .await?;

        let separator = if interaction.redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{separator}code={code}&state={}",
            interaction.redirect_uri,
            urlencoding_encode(&interaction.client_state)
        )
    } else {
        sqlx::query(
            "UPDATE authorization_interactions
             SET stage='denied', consumed_at=NOW(), updated_at=NOW() WHERE id=$1",
        )
        .bind(&interaction.id)
        .execute(&mut *transaction)
        .await?;

        let separator = if interaction.redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{separator}error=access_denied&state={}",
            interaction.redirect_uri,
            urlencoding_encode(&interaction.client_state)
        )
    };

    plane_audit::append(
        &mut transaction,
        AuditActor::realm_session(&realm_user_id, Some(&session_id), &interaction.realm_id),
        AuditEvent::new(
            "consent.recorded",
            AuditTarget::new("authorization_interaction", &interaction.id)
                .in_realm(&interaction.realm_id)
                .for_client(&interaction.client_id),
        )
        .with_outcome(if input.approve {
            AuditOutcome::Succeeded
        } else {
            AuditOutcome::Denied
        }),
    )
    .await?;
    transaction.commit().await?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(ConsentResult { redirect_to })))
}

// ---------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    refresh_token: String,
    scope: String,
}

#[derive(sqlx::FromRow)]
struct AuthorizationCodeRow {
    id: String,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
    realm_user_session_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    code_challenge: String,
}

#[derive(sqlx::FromRow)]
struct RefreshTokenRow {
    token_id: String,
    family_id: String,
    generation: i32,
    consumed_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
    realm_user_session_id: String,
    scopes: Vec<String>,
    family_status: String,
}

/// The token endpoint: authorization-code exchange and refresh rotation.
async fn token(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    headers: HeaderMap,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Result<Response, OAuthError> {
    let Form(request) =
        form.map_err(|_| OAuthError::direct("invalid_request", StatusCode::BAD_REQUEST))?;
    let realm_id = active_realm_id(state.db(), &realm_slug)
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or_else(|| OAuthError::direct("invalid_grant", StatusCode::BAD_REQUEST))?;
    require_protocol_issuance_ready(&state, &realm_id).await?;
    let client_id = authenticate_client(&state, &realm_id, &headers, &request).await?;

    let issued = match request.grant_type.as_str() {
        "authorization_code" => exchange_code(&state, &realm_id, &client_id, &request).await,
        "refresh_token" => rotate_refresh(&state, &realm_id, &client_id, &request).await,
        _ => Err(OAuthError::direct(
            "unsupported_grant_type",
            StatusCode::BAD_REQUEST,
        )),
    }?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok((StatusCode::OK, headers, Json(issued)).into_response())
}

async fn require_protocol_issuance_ready(
    state: &AppState,
    realm_id: &str,
) -> Result<(), OAuthError> {
    match protocol_issuance_ready(state, realm_id).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(OAuthError::direct(
            "temporarily_unavailable",
            StatusCode::SERVICE_UNAVAILABLE,
        )),
        Err(_) => Err(OAuthError::direct(
            "server_error",
            StatusCode::INTERNAL_SERVER_ERROR,
        )),
    }
}

async fn authenticate_client(
    state: &AppState,
    realm_id: &str,
    headers: &HeaderMap,
    request: &TokenRequest,
) -> Result<String, OAuthError> {
    let invalid = || OAuthError::direct("invalid_client", StatusCode::UNAUTHORIZED);

    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|decoded| {
            let (client_id, secret) = decoded.split_once(':')?;
            Some((client_id.to_owned(), secret.to_owned()))
        });

    let client_id = match (&basic, request.client_id.as_deref()) {
        (Some((basic_id, _)), Some(body_id)) if basic_id != body_id => return Err(invalid()),
        (Some((basic_id, _)), _) => basic_id.clone(),
        (None, Some(body_id)) => body_id.to_owned(),
        (None, None) => return Err(invalid()),
    };

    let client: Option<EligibleClient> = sqlx::query_as(
        "SELECT id, client_type, token_endpoint_auth_method, grant_types, require_pkce
         FROM oauth_clients WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(realm_id)
    .bind(&client_id)
    .fetch_optional(state.db())
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let client = client.ok_or_else(invalid)?;
    if !client.require_pkce
        || !client
            .grant_types
            .iter()
            .any(|grant| grant == &request.grant_type)
    {
        return Err(invalid());
    }

    match (
        client.client_type.as_str(),
        client.token_endpoint_auth_method.as_str(),
        basic,
    ) {
        ("public", "none", None) => Ok(client_id),
        ("confidential", "client_secret_basic", Some((basic_id, secret))) => {
            let valid = verify_client_secret_for_client(state, realm_id, Some(&basic_id), &secret)
                .await
                .map_err(|_| {
                    OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR)
                })?;
            if valid { Ok(client_id) } else { Err(invalid()) }
        }
        _ => Err(invalid()),
    }
}

/// Verifies a presented Client secret against its stored keyed-HMAC verifier.
///
/// `expected_client_id` binds the credential to the Client the request claims to be: a valid
/// secret whose credential row belongs to a different Client must not authenticate as this one.
async fn verify_client_secret_for_client(
    state: &AppState,
    realm_id: &str,
    expected_client_id: Option<&str>,
    presented: &str,
) -> Result<bool, KernelError> {
    let Some((credential_id, _)) = presented.split_once('.') else {
        return Ok(false);
    };
    let credential: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT client_id, secret_verifier FROM client_credentials
         WHERE realm_id = $1 AND id = $2 AND status = 'active' AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(realm_id)
    .bind(credential_id)
    .fetch_optional(state.db())
    .await?;
    let Some((client_id, verifier)) = credential else {
        return Ok(false);
    };
    if expected_client_id.is_some_and(|expected| expected != client_id) {
        return Ok(false);
    }
    let expected = client_secret_verifier(state, presented.as_bytes())?;
    Ok(subtle::ConstantTimeEq::ct_eq(expected.as_slice(), verifier.as_slice()).into())
}

/// Keyed-HMAC verifier for a Client secret. Never stores or logs the secret itself, only this
/// digest, so a database read cannot recover a usable credential.
fn client_secret_verifier(state: &AppState, secret: &[u8]) -> Result<Vec<u8>, KernelError> {
    let key = state
        .security()
        .client_secret_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("client-secret verifier is unavailable"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(secret);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Exchanges a single-use authorization code.
///
/// Everything compared here comes from the stored code, not from the request: the redirect URI,
/// the Client, the Realm, and the challenge. The request supplies the code and the verifier, and
/// must match what was bound at consent.
async fn exchange_code(
    state: &AppState,
    realm_id: &str,
    authenticated_client_id: &str,
    request: &TokenRequest,
) -> Result<TokenResponse, OAuthError> {
    let server_error = || OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR);
    let invalid_grant = || OAuthError::direct("invalid_grant", StatusCode::BAD_REQUEST);

    let code = request.code.as_deref().ok_or_else(invalid_grant)?;
    let code_verifier = request.code_verifier.as_deref().ok_or_else(invalid_grant)?;
    let redirect_uri = request.redirect_uri.as_deref().ok_or_else(invalid_grant)?;
    if !valid_pkce_verifier(code_verifier) {
        return Err(invalid_grant());
    }

    let digest = code_verifier_digest(state, code).map_err(|_| server_error())?;
    let mut transaction = state.db().begin().await.map_err(|_| server_error())?;

    let row: Option<AuthorizationCodeRow> = sqlx::query_as(
        "SELECT id, realm_id, client_id, realm_user_id, realm_user_session_id, redirect_uri,
                scopes, expires_at, consumed_at, code_challenge
         FROM authorization_codes
         WHERE code_verifier_digest=$1
         FOR UPDATE",
    )
    .bind(&digest)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| server_error())?;
    let row = row.ok_or_else(invalid_grant)?;

    // A replayed code is not merely expired: the code leaked, so nothing descending from it may
    // remain usable.
    if row.consumed_at.is_some() {
        sqlx::query(
            "UPDATE refresh_families
             SET status='revoked', revoked_at=NOW(), revocation_reason='replay_detected'
             WHERE realm_id=$1 AND realm_user_session_id=$2 AND status='active'",
        )
        .bind(&row.realm_id)
        .bind(&row.realm_user_session_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;
        transaction.commit().await.map_err(|_| server_error())?;
        return Err(invalid_grant());
    }

    if row.expires_at <= state.now()
        || row.realm_id != realm_id
        || row.client_id != authenticated_client_id
        || row.redirect_uri != redirect_uri
    {
        return Err(invalid_grant());
    }

    // PKCE: the presented verifier must hash to the challenge bound at authorization.
    let computed =
        URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, code_verifier.as_bytes()));
    if computed != row.code_challenge {
        return Err(invalid_grant());
    }

    // The session that authenticated the code must still be live.
    require_live_session(
        &mut transaction,
        state,
        &row.realm_id,
        &row.realm_user_session_id,
    )
    .await
    .map_err(|_| invalid_grant())?;
    let access = crate::client_access::resolve(
        &mut transaction,
        &row.realm_id,
        &row.client_id,
        &row.realm_user_id,
    )
    .await
    .map_err(|_| invalid_grant())?;
    if !access.has_access {
        return Err(invalid_grant());
    }

    sqlx::query("UPDATE authorization_codes SET consumed_at=NOW() WHERE id=$1")
        .bind(&row.id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;

    let family_id = new_id("rtf");
    sqlx::query(
        "INSERT INTO refresh_families(
            id, realm_id, client_id, realm_user_id, realm_user_session_id, scopes, status
         ) VALUES($1, $2, $3, $4, $5, $6, 'active')",
    )
    .bind(&family_id)
    .bind(&row.realm_id)
    .bind(&row.client_id)
    .bind(&row.realm_user_id)
    .bind(&row.realm_user_session_id)
    .bind(&row.scopes)
    .execute(&mut *transaction)
    .await
    .map_err(|_| server_error())?;

    let issued = issue(
        state,
        &mut transaction,
        &row.realm_id,
        &row.client_id,
        &row.realm_user_id,
        &row.realm_user_session_id,
        &family_id,
        1,
        &row.scopes,
        "authorization_code",
    )
    .await
    .map_err(|_| server_error())?;

    transaction.commit().await.map_err(|_| server_error())?;
    Ok(issued)
}

/// Rotates a refresh token, revoking the whole family on replay.
async fn rotate_refresh(
    state: &AppState,
    realm_id: &str,
    authenticated_client_id: &str,
    request: &TokenRequest,
) -> Result<TokenResponse, OAuthError> {
    let server_error = || OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR);
    let invalid_grant = || OAuthError::direct("invalid_grant", StatusCode::BAD_REQUEST);

    let presented = request.refresh_token.as_deref().ok_or_else(invalid_grant)?;
    let verifier = refresh_verifier(state, presented).map_err(|_| server_error())?;
    let mut transaction = state.db().begin().await.map_err(|_| server_error())?;

    let row: Option<RefreshTokenRow> = sqlx::query_as(
        "SELECT t.id AS token_id, t.family_id, t.generation, t.consumed_at, t.expires_at,
                f.realm_id, f.client_id, f.realm_user_id, f.realm_user_session_id, f.scopes,
                f.status AS family_status
         FROM refresh_tokens t
         JOIN refresh_families f ON f.id = t.family_id
         WHERE t.token_verifier=$1
         FOR UPDATE OF t, f",
    )
    .bind(&verifier)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| server_error())?;

    let row = row.ok_or_else(invalid_grant)?;

    // Replay: this generation was already rotated, so the token leaked. The whole lineage dies,
    // including the generation the legitimate client is holding — that is the point.
    if row.consumed_at.is_some() {
        sqlx::query(
            "UPDATE refresh_families
             SET status='revoked', revoked_at=NOW(), revocation_reason='replay_detected'
             WHERE id=$1 AND status='active'",
        )
        .bind(&row.family_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;
        plane_audit::append(
            &mut transaction,
            AuditActor::realm_session(
                &row.realm_user_id,
                Some(&row.realm_user_session_id),
                &row.realm_id,
            ),
            AuditEvent::new(
                "refresh.replay_detected",
                AuditTarget::new("refresh_family", &row.family_id)
                    .in_realm(&row.realm_id)
                    .for_client(&row.client_id),
            )
            .with_outcome(AuditOutcome::Denied),
        )
        .await
        .map_err(|_| server_error())?;
        transaction.commit().await.map_err(|_| server_error())?;
        return Err(invalid_grant());
    }

    if row.family_status != "active"
        || row.expires_at <= state.now()
        || row.realm_id != realm_id
        || row.client_id != authenticated_client_id
    {
        return Err(invalid_grant());
    }

    require_live_session(
        &mut transaction,
        state,
        &row.realm_id,
        &row.realm_user_session_id,
    )
    .await
    .map_err(|_| invalid_grant())?;

    let access = crate::client_access::resolve(
        &mut transaction,
        &row.realm_id,
        &row.client_id,
        &row.realm_user_id,
    )
    .await
    .map_err(|_| invalid_grant())?;
    if !access.has_access {
        return Err(invalid_grant());
    }

    // Consume the current generation before inserting its successor. The partial unique index
    // permits only one live token per family, and the transaction rolls this update back if
    // signing or persistence of the successor fails.
    sqlx::query("UPDATE refresh_tokens SET consumed_at=NOW() WHERE id=$1")
        .bind(&row.token_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;

    let issued = issue(
        state,
        &mut transaction,
        &row.realm_id,
        &row.client_id,
        &row.realm_user_id,
        &row.realm_user_session_id,
        &row.family_id,
        row.generation + 1,
        &row.scopes,
        "refresh_token",
    )
    .await
    .map_err(|_| server_error())?;

    // Link the consumed generation to the successor after it exists. Both changes commit with the
    // issued token evidence or neither does.
    sqlx::query(
        "UPDATE refresh_tokens SET
            replaced_by_id=(SELECT id FROM refresh_tokens
                            WHERE family_id=$2 AND generation=$3)
         WHERE id=$1",
    )
    .bind(&row.token_id)
    .bind(&row.family_id)
    .bind(row.generation + 1)
    .execute(&mut *transaction)
    .await
    .map_err(|_| server_error())?;

    transaction.commit().await.map_err(|_| server_error())?;
    Ok(issued)
}

/// The Realm User, their session, and their Realm must all still be usable.
async fn require_live_session(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    realm_id: &str,
    session_id: &str,
) -> Result<(), KernelError> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM realm_user_sessions s
            JOIN realm_users u ON u.realm_id = s.realm_id AND u.id = s.realm_user_id
            JOIN realms r ON r.id = s.realm_id
            WHERE s.id=$1 AND s.realm_id=$2 AND s.revoked_at IS NULL AND s.expires_at > $3
              AND s.security_revision = u.security_revision
              AND u.status='active' AND r.status='active'
              AND EXISTS(
                SELECT 1 FROM realm_user_credentials c
                WHERE c.realm_id=u.realm_id AND c.realm_user_id=u.id
                  AND c.status='active' AND c.revoked_at IS NULL
                  AND (c.expires_at IS NULL OR c.expires_at > $3)
              )
         )",
    )
    .bind(session_id)
    .bind(realm_id)
    .bind(state.now())
    .fetch_one(&mut **transaction)
    .await?;
    if live {
        Ok(())
    } else {
        Err(KernelError::unauthorized())
    }
}

/// Mints one access token and the next refresh generation.
#[allow(clippy::too_many_arguments)]
async fn issue(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    client_id: &str,
    realm_user_id: &str,
    session_id: &str,
    family_id: &str,
    generation: i32,
    scopes: &[String],
    grant_type: &str,
) -> Result<TokenResponse, KernelError> {
    let (issuer, security): (String, serde_json::Value) =
        sqlx::query_as("SELECT issuer, security_config FROM realms WHERE id=$1")
            .bind(realm_id)
            .fetch_one(&mut **transaction)
            .await?;
    let ttl = security
        .get("access_token_ttl_seconds")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(DEFAULT_ACCESS_TTL_SECONDS)
        .clamp(60, 3_600);
    let refresh_ttl = bounded_ttl(
        &security,
        "refresh_token_ttl_seconds",
        DEFAULT_REFRESH_TTL_SECONDS,
        300,
        31_536_000,
    );

    // Application authority only. These are Realm permission codes, which by construction can
    // never be management permissions (7.8), so a console permission cannot reach a token claim.
    let authority = crate::realm_roles::resolve(transaction, realm_id, realm_user_id).await?;
    let approved: std::collections::BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
    let roles: Vec<&String> = authority
        .direct_roles
        .iter()
        .chain(authority.group_roles.iter())
        .filter(|role| approved.contains(role.as_str()))
        .collect();
    let permissions: Vec<&String> = authority
        .permissions
        .iter()
        .filter(|permission| approved.contains(permission.as_str()))
        .collect();

    let audiences: Vec<String> = if scopes.is_empty() {
        vec![client_id.to_owned()]
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT r.audience
             FROM scopes s
             JOIN resource_servers r
               ON r.realm_id=s.realm_id AND r.id=s.resource_server_id AND r.status='active'
             WHERE s.realm_id=$1 AND s.name=ANY($2)
             ORDER BY r.audience",
        )
        .bind(realm_id)
        .bind(scopes)
        .fetch_all(&mut **transaction)
        .await?
    };

    let key: Option<(String, String, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT id, kid, encrypted_private_key, encryption_nonce FROM signing_keys
         WHERE realm_id=$1 AND status='active' AND not_before <= NOW()
           AND (sign_until IS NULL OR sign_until > NOW())
         ORDER BY not_before DESC
         LIMIT 1",
    )
    .bind(realm_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let (key_id, kid, encrypted, nonce) = key.ok_or_else(|| {
        // No signing key means the Realm is not ready to issue. Readiness gates this at 9.10; the
        // failure here is the backstop.
        KernelError::configuration("the realm has no active signing key")
    })?;

    let backend = state
        .key_backend()
        .ok_or_else(|| KernelError::configuration("no signing backend is configured"))?;

    let now = state.now();
    let expires_at = now + chrono::Duration::seconds(ttl);
    let jti = new_id("jti");
    let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
    let claims = serde_json::json!({
        "iss": issuer,
        "sub": realm_user_id,
        "realm_id": realm_id,
        "aud": audiences,
        "client_id": client_id,
        "exp": expires_at.timestamp(),
        "iat": now.timestamp(),
        "jti": jti,
        "scope": scopes.join(" "),
        "roles": roles,
        "permissions": permissions,
    });

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| KernelError::Internal)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|_| KernelError::Internal)?)
    );
    let signature = backend.sign_es256(&encrypted, &nonce, signing_input.as_bytes())?;
    let access_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

    let refresh = generate_handle(&mut |buf| state.fill_random(buf), "rtk")?;
    let refresh_digest = refresh_verifier(state, &refresh)?;
    sqlx::query(
        "INSERT INTO refresh_tokens(
            id, family_id, realm_id, token_verifier, generation, expires_at
         ) VALUES($1, $2, $3, $4, $5, NOW()+make_interval(secs=>$6))",
    )
    .bind(new_id("rtk"))
    .bind(family_id)
    .bind(realm_id)
    .bind(refresh_digest)
    .bind(generation)
    .bind(refresh_ttl)
    .execute(&mut **transaction)
    .await?;

    // Evidence only: no token material, not even a digest.
    sqlx::query(
        "INSERT INTO issued_tokens(
            id, realm_id, client_id, realm_user_id, grant_type, scopes, signing_key_id,
            refresh_family_id, access_token_expires_at
         ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(new_id("itk"))
    .bind(realm_id)
    .bind(client_id)
    .bind(realm_user_id)
    .bind(grant_type)
    .bind(scopes)
    .bind(&key_id)
    .bind(family_id)
    .bind(expires_at)
    .execute(&mut **transaction)
    .await?;

    plane_audit::append(
        transaction,
        AuditActor::realm_session(realm_user_id, Some(session_id), realm_id),
        AuditEvent::new(
            "token.issued",
            AuditTarget::new("realm_user", realm_user_id)
                .in_realm(realm_id)
                .for_client(client_id),
        ),
    )
    .await?;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ttl,
        refresh_token: refresh,
        scope: scopes.join(" "),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, Response, StatusCode, header},
        middleware::from_fn_with_state,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;
    use url::Url;

    use super::{client_secret_verifier, public_router};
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
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";

    struct Fixture {
        state: AppState,
        app: Router,
        realm_id: String,
        realm_slug: String,
        realm_user_id: String,
        client_id: String,
        redirect_uri: String,
    }

    fn oauth_app(pool: PgPool, communication: Arc<TestCommunication>) -> (AppState, Router) {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        let app = crate::management_identity::public_router()
            .merge(crate::realm_identity::public_router())
            .merge(crate::discovery::router())
            .merge(public_router())
            .merge(
                crate::tenant_realms::router()
                    .merge(crate::realm_identity::router())
                    .layer(from_fn_with_state(state.clone(), require_management)),
            )
            .with_state(state.clone());
        (state, app)
    }

    async fn send_json(
        app: &Router,
        method: Method,
        uri: &str,
        management_session: Option<&str>,
        body: Option<Value>,
    ) -> Response<Body> {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(session) = management_session {
            request = request.header(
                header::COOKIE,
                format!("auth360_management_session={session}"),
            );
        }
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&body).unwrap())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn send_form(
        app: &Router,
        uri: &str,
        fields: &[(&str, &str)],
        authorization: Option<&str>,
    ) -> Response<Body> {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs(fields.iter().copied());
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        app.clone()
            .oneshot(request.body(Body::from(serializer.finish())).unwrap())
            .await
            .unwrap()
    }

    async fn observable(response: Response<Body>) -> (StatusCode, Vec<u8>) {
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    fn challenge(verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(ring::digest::digest(
            &ring::digest::SHA256,
            verifier.as_bytes(),
        ))
    }

    fn authorization_uri(
        fixture: &Fixture,
        redirect_uri: &str,
        scope: &str,
        method: &str,
    ) -> String {
        let mut url = Url::parse(&format!(
            "http://local/realms/{}/oauth/authorize",
            fixture.realm_slug
        ))
        .unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &fixture.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", scope)
            .append_pair("state", "browser state & safe")
            .append_pair("code_challenge", &challenge(VERIFIER))
            .append_pair("code_challenge_method", method);
        format!(
            "{}?{}",
            url.path(),
            url.query().expect("authorization query")
        )
    }

    async fn start_authorization(fixture: &Fixture) -> (Response<Body>, String) {
        let response = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(fixture, &fixture.redirect_uri, "api:read", "S256"),
            None,
            None,
        )
        .await;
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("hosted login redirect")
            .to_str()
            .unwrap();
        let handle = Url::parse(location)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "interaction").then(|| value.into_owned()))
            .expect("opaque interaction handle");
        (response, handle)
    }

    async fn login_interaction(
        fixture: &Fixture,
        handle: &str,
        email: &str,
        password: &str,
    ) -> Response<Body> {
        send_json(
            &fixture.app,
            Method::POST,
            &format!("/oauth/interaction/{handle}/login"),
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await
    }

    async fn approve(fixture: &Fixture, handle: &str) -> String {
        let response = send_json(
            &fixture.app,
            Method::POST,
            &format!("/oauth/interaction/{handle}/consent"),
            None,
            Some(json!({ "approve": true })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let result: Value = decode(response).await;
        Url::parse(result["redirect_to"].as_str().unwrap())
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "code").then(|| value.into_owned()))
            .expect("authorization code")
    }

    async fn create_fixture(pool: PgPool, with_signing_key: bool) -> Fixture {
        let communication = Arc::new(TestCommunication::default());
        let (state, app) = oauth_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "owner@example.test").await;
        let session = verified["session_handle"].as_str().unwrap();
        let tenant_id = verified["tenant_id"].as_str().unwrap();
        let owner_user_id = verified["user_id"].as_str().unwrap();

        let realm_slug = "oauth-realm";
        let realm: Value = decode(
            send_json(
                &app,
                Method::POST,
                &format!("/tenants/{tenant_id}/realms"),
                Some(session),
                Some(json!({
                    "slug": realm_slug,
                    "name": "OAuth Realm",
                    "issuer": "https://oauth.example.test"
                })),
            )
            .await,
        )
        .await;
        let realm_id = realm["id"].as_str().unwrap().to_owned();

        let user: Value = decode(
            send_json(
                &app,
                Method::POST,
                &format!("/tenants/{tenant_id}/realms/{realm_id}/users"),
                Some(session),
                Some(json!({ "display_name": "Ada", "email": "ada@example.test" })),
            )
            .await,
        )
        .await;
        let realm_user_id = user["id"].as_str().unwrap().to_owned();
        let recovery = send_json(
            &app,
            Method::POST,
            &format!("/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/recovery"),
            Some(session),
            None,
        )
        .await;
        assert_eq!(recovery.status(), StatusCode::OK);
        let recovery_url = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.2.contains("/recover"))
            .expect("recovery message")
            .2;
        let recovery_token = Url::parse(&recovery_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
            .expect("recovery token");
        let completed = send_json(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": recovery_token, "password": PASSWORD })),
        )
        .await;
        assert_eq!(completed.status(), StatusCode::OK);

        let client_id = "cli_oauth_protocol".to_owned();
        let redirect_uri = "https://client.example.test/callback".to_owned();
        sqlx::query(
            "INSERT INTO oauth_clients(
                id, realm_id, name, client_type, token_endpoint_auth_method,
                grant_types, require_pkce
             ) VALUES($1,$2,'Protocol client','public','none',
                      ARRAY['authorization_code','refresh_token'],TRUE)",
        )
        .bind(&client_id)
        .bind(&realm_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO client_redirect_uris(id,realm_id,client_id,redirect_uri)
             VALUES('rdu_oauth_callback',$1,$2,$3)",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&redirect_uri)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO resource_servers(id,realm_id,name,audience,status)
             VALUES('res_oauth_api',$1,'Example API','https://api.example.test','active')",
        )
        .bind(&realm_id)
        .execute(&pool)
        .await
        .unwrap();
        for (id, name) in [
            ("scp_oauth_read", "api:read"),
            ("scp_oauth_write", "api:write"),
        ] {
            sqlx::query(
                "INSERT INTO scopes(id,realm_id,resource_server_id,name,description)
                 VALUES($1,$2,'res_oauth_api',$3,$3)",
            )
            .bind(id)
            .bind(&realm_id)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id)
             VALUES('csm_oauth_read',$1,$2,'scp_oauth_read')",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO client_user_mappings(
                id,realm_id,client_id,realm_user_id,status,created_by_user_id
             ) VALUES('cum_oauth_user',$1,$2,$3,'active',$4)",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&realm_user_id)
        .bind(owner_user_id)
        .execute(&pool)
        .await
        .unwrap();

        for permission in ["api:read", "api:write"] {
            sqlx::query("INSERT INTO realm_permissions(realm_id,code) VALUES($1,$2)")
                .bind(&realm_id)
                .bind(permission)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO realm_roles(id,realm_id,code,name,created_by_user_id)
             VALUES('rrol_oauth_reader',$1,'api_user','API user',$2)",
        )
        .bind(&realm_id)
        .bind(owner_user_id)
        .execute(&pool)
        .await
        .unwrap();
        for (id, permission) in [
            ("rrpm_oauth_read", "api:read"),
            ("rrpm_oauth_write", "api:write"),
        ] {
            sqlx::query(
                "INSERT INTO realm_role_permission_mappings(
                    id,realm_id,realm_role_id,permission_code
                 ) VALUES($1,$2,'rrol_oauth_reader',$3)",
            )
            .bind(id)
            .bind(&realm_id)
            .bind(permission)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO realm_user_role_mappings(
                id,realm_id,realm_user_id,realm_role_id,created_by_user_id
             ) VALUES('rurm_oauth_user',$1,$2,'rrol_oauth_reader',$3)",
        )
        .bind(&realm_id)
        .bind(&realm_user_id)
        .bind(owner_user_id)
        .execute(&pool)
        .await
        .unwrap();

        if with_signing_key {
            let generated = state
                .key_backend()
                .expect("test signing backend")
                .generate_es256("oauth-main")
                .unwrap();
            sqlx::query(
                "INSERT INTO signing_keys(
                    id,realm_id,kid,algorithm,status,public_jwk,encrypted_private_key,
                    encryption_nonce,backend_ref,not_before
                 ) VALUES('key_oauth_main',$1,'oauth-main','ES256','active',$2,$3,$4,$5,NOW())",
            )
            .bind(&realm_id)
            .bind(generated.public_jwk)
            .bind(generated.encrypted_private_key)
            .bind(generated.encryption_nonce.to_vec())
            .bind(generated.backend_ref)
            .execute(&pool)
            .await
            .unwrap();
        }

        Fixture {
            state,
            app,
            realm_id,
            realm_slug: realm_slug.to_owned(),
            realm_user_id,
            client_id,
            redirect_uri,
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn authorization_code_refresh_and_replay_are_bound_and_secret_safe(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (started, handle) = start_authorization(&fixture).await;
        assert_eq!(started.status(), StatusCode::FOUND);
        assert_eq!(started.headers()[header::CACHE_CONTROL], "no-store");

        let stored_handle: Vec<u8> = sqlx::query_scalar(
            "SELECT handle_verifier FROM authorization_interactions WHERE client_id=$1",
        )
        .bind(&fixture.client_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_ne!(stored_handle, handle.as_bytes());

        let view = send_json(
            &fixture.app,
            Method::GET,
            &format!("/oauth/interaction/{handle}"),
            None,
            None,
        )
        .await;
        let view: Value = decode(view).await;
        let rendered = serde_json::to_string(&view).unwrap();
        assert_eq!(view["client_name"], "Protocol client");
        assert!(!rendered.contains(&fixture.redirect_uri));
        assert!(!rendered.contains(&handle));

        let login = login_interaction(&fixture, &handle, "ada@example.test", PASSWORD).await;
        assert_eq!(login.status(), StatusCode::OK);
        assert!(
            login.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .starts_with("auth360_realm_session=")
        );
        let code = approve(&fixture, &handle).await;

        let first = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &fixture.redirect_uri),
                ("code_verifier", VERIFIER),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(first.status(), StatusCode::OK);
        let first: Value = decode(first).await;
        let first_refresh = first["refresh_token"].as_str().unwrap().to_owned();
        assert!(!first["access_token"].as_str().unwrap().is_empty());

        let (stored_code, stored_refresh): (Vec<u8>, Vec<u8>) = sqlx::query_as(
            "SELECT c.code_verifier_digest, t.token_verifier
             FROM authorization_codes c CROSS JOIN refresh_tokens t LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_ne!(stored_code, code.as_bytes());
        assert_ne!(stored_refresh, first_refresh.as_bytes());

        let payload = first["access_token"]
            .as_str()
            .unwrap()
            .split('.')
            .nth(1)
            .unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(claims["sub"], fixture.realm_user_id);
        assert_eq!(claims["realm_id"], fixture.realm_id);
        assert_eq!(claims["permissions"], json!(["api:read"]));
        assert!(!claims.to_string().contains("api:write"));
        assert!(!claims.to_string().contains("tenant"));

        let evidence: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM issued_tokens),
                    (SELECT count(*) FROM refresh_tokens WHERE octet_length(token_verifier)=32)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(evidence, (1, 1));
        let database_text: String = sqlx::query_scalar(
            "SELECT coalesce(string_agg(coalesce(scopes::TEXT,''),' '),'') FROM issued_tokens",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!database_text.contains(first["access_token"].as_str().unwrap()));

        let rotated = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &first_refresh),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(rotated.status(), StatusCode::OK);
        let rotated: Value = decode(rotated).await;
        let second_refresh = rotated["refresh_token"].as_str().unwrap().to_owned();
        assert_ne!(first_refresh, second_refresh);

        let replay = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &first_refresh),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
        let family_status: String =
            sqlx::query_scalar("SELECT status FROM refresh_families LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(family_status, "revoked");

        let descendant = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &second_refresh),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(descendant.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn authorization_errors_never_reflect_an_untrusted_redirect(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let evil = "https://evil.example/callback";
        let response = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(&fixture, evil, "api:read", "S256"),
            None,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get(header::LOCATION).is_none());

        let invalid_scope = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(&fixture, &fixture.redirect_uri, "api:write", "S256"),
            None,
            None,
        )
        .await;
        assert_eq!(invalid_scope.status(), StatusCode::FOUND);
        let location = invalid_scope.headers()[header::LOCATION].to_str().unwrap();
        assert!(location.starts_with(&fixture.redirect_uri));
        assert!(location.contains("error=invalid_scope"));

        let downgrade = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(&fixture, &fixture.redirect_uri, "api:read", "plain"),
            None,
            None,
        )
        .await;
        assert_eq!(downgrade.status(), StatusCode::FOUND);
        assert!(
            downgrade.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .contains("error=invalid_request")
        );

        let interactions: i64 =
            sqlx::query_scalar("SELECT count(*) FROM authorization_interactions")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(interactions, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn hosted_login_is_bounded_and_requires_client_access(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;

        let (_, wrong_handle) = start_authorization(&fixture).await;
        let wrong = observable(
            login_interaction(
                &fixture,
                &wrong_handle,
                "ada@example.test",
                "wrong password",
            )
            .await,
        )
        .await;

        let (_, management_handle) = start_authorization(&fixture).await;
        let management = observable(
            login_interaction(&fixture, &management_handle, "owner@example.test", PASSWORD).await,
        )
        .await;
        assert_eq!(wrong, management);
        assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);

        sqlx::query(
            "UPDATE client_user_mappings SET status='revoked', revoked_at=NOW()
             WHERE realm_user_id=$1",
        )
        .bind(&fixture.realm_user_id)
        .execute(&pool)
        .await
        .unwrap();
        let (_, no_access_handle) = start_authorization(&fixture).await;
        let no_access = observable(
            login_interaction(&fixture, &no_access_handle, "ada@example.test", PASSWORD).await,
        )
        .await;
        assert_eq!(wrong, no_access);

        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM realm_user_sessions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sessions, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn consent_is_server_bound_single_use_and_denial_issues_no_code(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );

        let substitution = send_json(
            &fixture.app,
            Method::POST,
            &format!("/oauth/interaction/{handle}/consent"),
            None,
            Some(json!({
                "approve": true,
                "client_id": "cli_attacker",
                "redirect_uri": "https://evil.example/callback",
                "scope": "api:write"
            })),
        )
        .await;
        assert_eq!(substitution.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let code = approve(&fixture, &handle).await;
        assert!(!code.is_empty());
        let replay = send_json(
            &fixture.app,
            Method::POST,
            &format!("/oauth/interaction/{handle}/consent"),
            None,
            Some(json!({ "approve": true })),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        let (_, denied_handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &denied_handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let denial = send_json(
            &fixture.app,
            Method::POST,
            &format!("/oauth/interaction/{denied_handle}/consent"),
            None,
            Some(json!({ "approve": false })),
        )
        .await;
        assert_eq!(denial.status(), StatusCode::OK);
        let denial: Value = decode(denial).await;
        assert!(
            denial["redirect_to"]
                .as_str()
                .unwrap()
                .starts_with(&fixture.redirect_uri)
        );
        assert!(
            denial["redirect_to"]
                .as_str()
                .unwrap()
                .contains("error=access_denied")
        );
        let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM authorization_codes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(codes, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn code_exchange_rechecks_every_binding_and_rolls_back_without_signing(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(&fixture, &handle).await;

        for (redirect, verifier, client) in [
            (
                "https://client.example.test/other",
                VERIFIER,
                fixture.client_id.as_str(),
            ),
            (
                &fixture.redirect_uri,
                "wrong-verifier-that-is-long-enough-abcdefghijklmnopqrstuvwxyz",
                fixture.client_id.as_str(),
            ),
            (&fixture.redirect_uri, VERIFIER, "cli_wrong_client"),
        ] {
            let response = send_form(
                &fixture.app,
                &format!("/realms/{}/oauth/token", fixture.realm_slug),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", redirect),
                    ("code_verifier", verifier),
                    ("client_id", client),
                ],
                None,
            )
            .await;
            assert!(matches!(
                response.status(),
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
            ));
        }

        sqlx::query("UPDATE signing_keys SET status='retired' WHERE realm_id=$1")
            .bind(&fixture.realm_id)
            .execute(&pool)
            .await
            .unwrap();

        let unavailable = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &fixture.redirect_uri),
                ("code_verifier", VERIFIER),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let unavailable: Value = decode(unavailable).await;
        assert_eq!(unavailable["error"], "temporarily_unavailable");
        let consumed: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT consumed_at FROM authorization_codes LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            consumed.is_none(),
            "failed signing must roll back code consumption"
        );
        let evidence: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(evidence, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn confidential_clients_require_their_own_basic_secret(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query(
            "UPDATE oauth_clients SET client_type='confidential',
                token_endpoint_auth_method='client_secret_basic' WHERE id=$1",
        )
        .bind(&fixture.client_id)
        .execute(&pool)
        .await
        .unwrap();
        let secret = "crd_oauth_secret.this-is-the-secret";
        let verifier = client_secret_verifier(&fixture.state, secret.as_bytes()).unwrap();
        sqlx::query(
            "INSERT INTO client_credentials(
                id,realm_id,client_id,secret_verifier,status
             ) VALUES('crd_oauth_secret',$1,$2,$3,'active')",
        )
        .bind(&fixture.realm_id)
        .bind(&fixture.client_id)
        .bind(verifier)
        .execute(&pool)
        .await
        .unwrap();

        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(&fixture, &handle).await;
        let token_uri = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", fixture.redirect_uri.as_str()),
            ("code_verifier", VERIFIER),
            ("client_id", fixture.client_id.as_str()),
        ];
        assert_eq!(
            send_form(&fixture.app, &token_uri, &fields, None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let wrong = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:wrong", fixture.client_id))
        );
        assert_eq!(
            send_form(&fixture.app, &token_uri, &fields, Some(&wrong))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{secret}", fixture.client_id))
        );
        assert_eq!(
            send_form(&fixture.app, &token_uri, &fields, Some(&basic))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_form(&fixture.app, &token_uri, &fields, Some(&basic))
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "an authorization code is single-use"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn discovery_advertises_only_after_cutover_and_protocol_readiness(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query(
            "UPDATE identity_plane_migration_gate SET phase='backfilled', updated_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        let uri = format!(
            "/.well-known/oauth-authorization-server/realms/{}",
            fixture.realm_slug
        );

        let before: Value =
            decode(send_json(&fixture.app, Method::GET, &uri, None, None).await).await;
        assert!(before["authorization_endpoint"].is_null());
        assert!(before["token_endpoint"].is_null());
        assert!(before["grant_types_supported"].is_null());

        let unavailable = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(&fixture, &fixture.redirect_uri, "api:read", "S256"),
            None,
            None,
        )
        .await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let unavailable: Value = decode(unavailable).await;
        assert_eq!(unavailable["error"], "temporarily_unavailable");

        sqlx::query(
            "UPDATE identity_plane_migration_gate SET phase='cutover', updated_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        let ready: Value =
            decode(send_json(&fixture.app, Method::GET, &uri, None, None).await).await;
        assert_eq!(
            ready["authorization_endpoint"],
            "https://oauth.example.test/oauth/authorize"
        );
        assert_eq!(
            ready["token_endpoint"],
            "https://oauth.example.test/oauth/token"
        );
        assert_eq!(ready["response_types_supported"], json!(["code"]));
        assert_eq!(
            ready["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(ready["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            ready["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );

        sqlx::query(
            "UPDATE oauth_clients SET client_type='confidential',
                token_endpoint_auth_method='client_secret_basic' WHERE id=$1",
        )
        .bind(&fixture.client_id)
        .execute(&pool)
        .await
        .unwrap();
        let confidential: Value =
            decode(send_json(&fixture.app, Method::GET, &uri, None, None).await).await;
        assert_eq!(
            confidential["token_endpoint_auth_methods_supported"],
            json!(["client_secret_basic"])
        );

        sqlx::query("UPDATE signing_keys SET status='retired' WHERE realm_id=$1")
            .bind(&fixture.realm_id)
            .execute(&pool)
            .await
            .unwrap();
        let unavailable: Value =
            decode(send_json(&fixture.app, Method::GET, &uri, None, None).await).await;
        assert!(unavailable["authorization_endpoint"].is_null());

        let oidc = send_json(
            &fixture.app,
            Method::GET,
            &format!(
                "/realms/{}/.well-known/openid-configuration",
                fixture.realm_slug
            ),
            None,
            None,
        )
        .await;
        assert_eq!(oidc.status(), StatusCode::NOT_FOUND);
    }

    /// The spec's own scenario for the application plane: a Realm User approving consent must
    /// attribute only that Realm User and Realm. No management User, session, or Tenant appears,
    /// even though a management User owns the Realm the Client lives in (10.4).
    #[sqlx::test(migrations = "./migrations")]
    async fn consent_approval_attributes_only_the_realm_user_and_realm(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        approve(&fixture, &handle).await;

        #[allow(clippy::type_complexity)]
        let (
            plane,
            actor_realm_user,
            actor_realm_session,
            actor_user,
            actor_tenant,
            target_realm,
            target_client,
        ): (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT plane, actor_realm_user_id, actor_realm_user_session_id,
                    actor_user_id, actor_tenant_id, target_realm_id, target_client_id
             FROM plane_audit_events
             WHERE event_type='consent.recorded'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(plane, "application");
        assert_eq!(
            actor_realm_user.as_deref(),
            Some(fixture.realm_user_id.as_str())
        );
        assert!(actor_realm_session.is_some());
        assert_eq!(
            actor_user, None,
            "no management User must appear as the actor of a consent decision"
        );
        assert_eq!(
            actor_tenant, None,
            "the Tenant owning the Realm is not a party to the Realm User's own action"
        );
        assert_eq!(target_realm.as_deref(), Some(fixture.realm_id.as_str()));
        assert_eq!(target_client.as_deref(), Some(fixture.client_id.as_str()));
    }
}
