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

use crate::contracts::secrets::SecretInput;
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
use hmac::{Hmac, KeyInit, Mac};
use ring::{digest, signature::ECDSA_P256_SHA256_FIXED};
use sha2::Sha256;

use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    discovery::protocol_issuance_ready,
    domain::new_id,
    error::KernelError,
    plane_audit::{
        self, AuditActor, AuditEvent, AuditMetadata, AuditOutcome, AuditPlane, AuditTarget,
    },
    realm_authentication::{create_verified_session, session_cookie, verify_password},
};

const DEFAULT_INTERACTION_TTL_SECONDS: i32 = 600;
const DEFAULT_CODE_TTL_SECONDS: i32 = 60;
const DEFAULT_ACCESS_TTL_SECONDS: i64 = 900;
const DEFAULT_REFRESH_TTL_SECONDS: i32 = 1_209_600;

/// Standard OIDC scopes intrinsic to the authorization server itself rather than to any
/// particular resource server, so they never need a `client_scope_mappings` row: every OIDC
/// provider treats `openid`/`profile`/`email` this way, unlike an API-specific scope such as
/// `api:read`, which does need one.
use crate::contracts::scopes::{AUTHORIZATION_MODEL, INTRINSIC_OIDC_SCOPES, ScopeBinding};
use crate::scope_authority;

pub(crate) fn public_router() -> Router<AppState> {
    Router::new()
        .route("/realms/{realm_slug}/oauth/authorize", get(authorize))
        .route("/realms/{realm_slug}/oauth/token", post(token))
        .route("/realms/{realm_slug}/oauth/revoke", post(revoke))
        .route("/realms/{realm_slug}/oauth/introspect", post(introspect))
        .route("/realms/{realm_slug}/oidc/userinfo", get(userinfo))
        .route(
            "/realms/{realm_slug}/oidc/logout",
            get(end_session_get).post(end_session_post),
        )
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

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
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
#[utoipa::path(get, path = "/realms/{realm_slug}/oauth/authorize", params(("realm_slug" = String, Path), AuthorizeQuery), responses((status = 302, description = "Success" , headers(("Location" = String, description = "API-validated continuation"))), (status = 400, description = "OAuth error", body = crate::contracts::oauth::OAuthErrorResponse), (status = 401, description = "Client authentication failed", body = crate::contracts::oauth::OAuthErrorResponse)))]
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
        // `INTRINSIC_OIDC_SCOPES` are always allowed rather than requiring a `client_scope_mappings`
        // row - no API's audience owns them.
        let mut allowed: Vec<String> = sqlx::query_scalar(
            "SELECT r.slug || ':' || s.name FROM client_scope_mappings m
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
        allowed.extend(
            INTRINSIC_OIDC_SCOPES
                .iter()
                .map(|scope| (*scope).to_owned()),
        );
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
    if !scope_authority::lock_realm(&mut transaction, &realm_id)
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?
    {
        return Err(redirect("invalid_scope"));
    }
    let bindings =
        scope_authority::client_scopes(&mut transaction, &realm_id, &client_id, &requested, true)
            .await
            .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?
            .ok_or_else(|| redirect("invalid_scope"))?;
    sqlx::query(
        "INSERT INTO authorization_interactions(
            id, realm_id, client_id, handle_verifier, redirect_uri, requested_scope, client_state,
            code_challenge, code_challenge_method, stage, expires_at, scope_bindings
         ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, 'S256', 'awaiting_login',
                  NOW()+make_interval(secs=>$9),$10)",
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
    .bind(sqlx::types::Json(&bindings))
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
    #[sqlx(json)]
    scope_bindings: Vec<ScopeBinding>,
}

async fn load_interaction(
    executor: &mut sqlx::PgConnection,
    state: &AppState,
    handle: &str,
) -> Result<InteractionRow, KernelError> {
    let verifier = interaction_verifier(state, handle)?;
    let realm: Option<String> = sqlx::query_scalar(
        "SELECT realm_id FROM authorization_interactions WHERE handle_verifier=$1",
    )
    .bind(&verifier)
    .fetch_optional(&mut *executor)
    .await?;
    let realm = realm.ok_or_else(KernelError::unauthorized)?;
    if !scope_authority::lock_realm(executor, &realm).await? {
        return Err(KernelError::unauthorized());
    }
    let row: Option<InteractionRow> = sqlx::query_as(
        "SELECT id, realm_id, client_id, redirect_uri, requested_scope, client_state,
                code_challenge, stage, realm_user_id, realm_user_session_id, expires_at, consumed_at, scope_bindings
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
    // Mirrors `authorize`'s own scope check, including the same `INTRINSIC_OIDC_SCOPES` exception:
    // those scopes must not need a `client_scope_mappings` row here either, or a Client requesting
    // one would pass `authorize` only to fail this re-check at login.
    let access = crate::client_access::resolve(
        executor,
        &interaction.realm_id,
        &interaction.client_id,
        realm_user_id,
    )
    .await?;
    if !client_eligible || !access.has_access {
        return Err(KernelError::invalid_credentials());
    }
    if !scope_authority::delegated_scopes(
        executor,
        &interaction.realm_id,
        &interaction.client_id,
        realm_user_id,
        &requested,
        &interaction.scope_bindings,
    )
    .await?
    {
        return Err(KernelError::InvalidScope);
    }
    Ok(())
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct InteractionView {
    realm_id: String,
    password_setup_recommended: bool,
    stage: String,
    client_name: String,
    /// Scope names and their descriptions, which is all the consent screen may show. No Client
    /// secret, no redirect URI, no interaction identifier.
    scopes: Vec<ScopeView>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = OAuthInteractionScope)]
struct ScopeView {
    name: String,
    description: String,
}

/// The display-safe view of an interaction, for the hosted login and consent pages.
#[utoipa::path(
    get, path = "/oauth/interaction/{handle}", operation_id = "oauth_interaction_view", tag = "Hosted Login and Consent",
    params(("handle" = String, Path, description = "Bound opaque interaction handle")),
    responses(
        (status = 200, description = "Success; no-store", body = InteractionView),
        (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Interaction or credential unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Interaction unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security()
)]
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

    let password_setup_recommended = if let Some(user) = &interaction.realm_user_id {
        sqlx::query_scalar::<_,bool>("SELECT u.local_password_allowed AND r.local_password_allowed AND NOT EXISTS(SELECT 1 FROM realm_user_credentials c WHERE c.realm_id=u.realm_id AND c.realm_user_id=u.id AND c.status='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>NOW())) FROM realm_users u JOIN realms r ON r.id=u.realm_id WHERE u.realm_id=$1 AND u.id=$2")
            .bind(&interaction.realm_id).bind(user).fetch_one(&mut *transaction).await?
    } else {
        false
    };
    let requested: Vec<String> = interaction
        .requested_scope
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let scopes: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.slug || ':' || s.name AS name,s.description FROM scopes s JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id WHERE s.realm_id=$1 AND (r.slug || ':' || s.name)=ANY($2) ORDER BY name",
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
            realm_id: interaction.realm_id,
            password_setup_recommended,
            stage: interaction.stage,
            client_name,
            scopes: scopes
                .into_iter()
                .map(|(name, description)| ScopeView { name, description })
                .collect(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct InteractionLoginRequest {
    email: String,
    password: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct InteractionLoginResult {
    stage: String,
}

/// Hosted login: authenticates a Realm User against the interaction's own Realm.
///
/// The Realm comes from the interaction, not from the request, so a credential is always checked
/// against the Realm the authorization was started for. A management credential fails here exactly
/// as a wrong password does.
#[utoipa::path(
    post, path = "/oauth/interaction/{handle}/login", operation_id = "oauth_interaction_login", tag = "Hosted Login and Consent",
    params(("handle" = String, Path, description = "Bound opaque interaction handle")),
    request_body = InteractionLoginRequest,
    responses(
        (status = 200, description = "Success; no-store", body = InteractionLoginResult),
        (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Interaction or credential unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Interaction unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security()
)]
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

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ConsentRequest {
    approve: bool,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct ConsentResult {
    redirect_to: String,
}

/// Records a consent decision and completes or denies the interaction.
///
/// The approved scopes are the interaction's own requested set, not anything this request carries:
/// a User approves what they were shown, and the request says only whether they approved it.
#[utoipa::path(
    post, path = "/oauth/interaction/{handle}/consent", operation_id = "oauth_interaction_consent", tag = "Hosted Login and Consent",
    params(("handle" = String, Path, description = "Bound opaque interaction handle")),
    request_body = ConsentRequest,
    responses(
        (status = 200, description = "Success; no-store", body = ConsentResult),
        (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Interaction or credential unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Interaction unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security()
)]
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
                scopes, expires_at, scope_bindings
             ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, 'S256', $9,
                      NOW()+make_interval(secs=>$10),$11)",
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
        .bind(sqlx::types::Json(&interaction.scope_bindings))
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

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[schema(as = OAuthTokenRequest)]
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
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = OAuthTokenResponse)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    refresh_token: Option<String>,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    id_token: Option<String>,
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
    #[sqlx(json)]
    scope_bindings: Vec<ScopeBinding>,
}

#[derive(sqlx::FromRow)]
struct RefreshTokenRow {
    token_id: String,
    family_id: String,
    generation: i32,
    consumed_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
    realm_user_session_id: String,
    scopes: Vec<String>,
    family_status: String,
    #[sqlx(json)]
    scope_bindings: Vec<ScopeBinding>,
}

/// The token endpoint: authorization-code exchange and refresh rotation.
#[utoipa::path(post, path = "/realms/{realm_slug}/oauth/token", params(("realm_slug" = String, Path)), request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"), responses((status = 200, description = "Success", body = TokenResponse), (status = 400, description = "OAuth error", body = crate::contracts::oauth::OAuthErrorResponse), (status = 401, description = "Client authentication failed", body = crate::contracts::oauth::OAuthErrorResponse)), security(("clientBasic" = []), ()))]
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
    let client_id = authenticate_client(&state, &realm_id, &headers, &request).await?;

    let issued = match request.grant_type.as_str() {
        "authorization_code" => {
            exchange_code(&state, &headers, &realm_id, &client_id, &request).await
        }
        "refresh_token" => rotate_refresh(&state, &headers, &realm_id, &client_id, &request).await,
        "client_credentials" => {
            issue_client_credentials(&state, &realm_id, &client_id, &headers, &request).await
        }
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

/// Records a denied client-credentials attempt against a Client that DID resolve in this Realm.
/// A request whose `client_id` never resolves to a Client has no target to attribute the event
/// to and MUST NOT call this - see the `oauth-client-credentials` audit requirement.
async fn audit_client_credentials_denied(
    state: &AppState,
    realm_id: &str,
    client_id: &str,
    reason: &'static str,
) -> Result<(), OAuthError> {
    let mut transaction = state
        .db()
        .begin()
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    plane_audit::append(
        &mut transaction,
        AuditActor::Anonymous(AuditPlane::Application),
        AuditEvent::new(
            "token.client_credentials.denied",
            AuditTarget::new("oauth_client", client_id)
                .in_realm(realm_id)
                .for_client(client_id),
        )
        .with_outcome(AuditOutcome::Denied)
        .with_metadata(
            AuditMetadata::new().insert("reason", reason).map_err(|_| {
                OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR)
            })?,
        ),
    )
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    transaction
        .commit()
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))
}

/// Non-human issuance deliberately does not reuse `issue`: it has no Realm User, session,
/// refresh family, refresh token, or ID token.  Keeping it separate makes accidental claim or
/// lifecycle leakage between the two principal kinds much harder.
async fn issue_client_credentials(
    state: &AppState,
    realm_id: &str,
    client_id: &str,
    headers: &HeaderMap,
    request: &TokenRequest,
) -> Result<TokenResponse, OAuthError> {
    let invalid_scope = || OAuthError::direct("invalid_scope", StatusCode::BAD_REQUEST);
    let invalid_client = || OAuthError::direct("invalid_client", StatusCode::UNAUTHORIZED);
    let mut transaction = state
        .db()
        .begin()
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    if !scope_authority::lock_realm(&mut transaction, realm_id)
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?
    {
        return Err(invalid_client());
    }
    let client: Option<(String, Vec<String>, bool)> = sqlx::query_as(
        "SELECT client_type, grant_types, require_dpop FROM oauth_clients
         WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(realm_id)
    .bind(client_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let Some((kind, grants, require_dpop)) = client else {
        return Err(invalid_client());
    };
    if kind != "confidential" || !grants.iter().any(|grant| grant == "client_credentials") {
        audit_client_credentials_denied(state, realm_id, client_id, "unauthorized_client").await?;
        return Err(OAuthError::direct(
            "unauthorized_client",
            StatusCode::BAD_REQUEST,
        ));
    }
    let allowed: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT r.slug || ':' || s.name, r.audience, r.require_dpop FROM client_scope_mappings c
         JOIN scopes s ON s.realm_id=c.realm_id AND s.id=c.scope_id
         JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id
         WHERE c.realm_id=$1 AND c.client_id=$2 AND r.status='active' AND r.slug IS NOT NULL ORDER BY s.name",
    )
    .bind(realm_id)
    .bind(client_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let scopes = match request
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => value
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        None if allowed.len() == 1 => vec![allowed[0].0.clone()],
        None => {
            audit_client_credentials_denied(state, realm_id, client_id, "invalid_scope").await?;
            return Err(invalid_scope());
        }
    };
    if scopes
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != scopes.len()
        || scopes.is_empty()
        || scopes
            .iter()
            .any(|scope| !allowed.iter().any(|(name, _, _)| name == scope))
    {
        audit_client_credentials_denied(state, realm_id, client_id, "invalid_scope").await?;
        return Err(invalid_scope());
    }
    let mut audiences = scopes
        .iter()
        .filter_map(|scope| {
            allowed
                .iter()
                .find(|(name, _, _)| name == scope)
                .map(|(_, audience, _)| audience.clone())
        })
        .collect::<Vec<_>>();
    audiences.sort();
    audiences.dedup();
    require_protocol_issuance_ready(state, realm_id).await?;
    let (slug, security): (String, serde_json::Value) =
        sqlx::query_as("SELECT slug, security_config FROM realms WHERE id=$1")
            .bind(realm_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let issuer = state.security().realm_issuer(&slug);
    let ttl = bounded_ttl(
        &security,
        "access_token_ttl_seconds",
        DEFAULT_ACCESS_TTL_SECONDS as i32,
        60,
        3600,
    ) as i64;
    let realm_requires_dpop = matches!(
        security
            .get("dpop_policy")
            .and_then(serde_json::Value::as_str),
        Some("required") | Some("required_for_agents")
    );
    let resource_requires_dpop = scopes.iter().any(|scope| {
        allowed
            .iter()
            .any(|(name, _, required)| name == scope && *required)
    });
    let dpop_jkt = if require_dpop || realm_requires_dpop || resource_requires_dpop {
        match verify_dpop_proof(
            headers,
            state,
            &format!("{}/oauth/token", issuer.trim_end_matches('/')),
        ) {
            Ok(jkt) => Some(jkt),
            Err(err) => {
                audit_client_credentials_denied(state, realm_id, client_id, "invalid_dpop_proof")
                    .await?;
                return Err(err);
            }
        }
    } else {
        None
    };
    let key: Option<SigningKeyRow> = sqlx::query_as(
        "SELECT id, kid, COALESCE(encrypted_private_key,''::bytea), COALESCE(encryption_nonce,''::bytea), backend_ref FROM signing_keys WHERE realm_id=$1 AND status='active' AND not_before<=NOW() AND (sign_until IS NULL OR sign_until>NOW()) ORDER BY not_before DESC LIMIT 1"
    ).bind(realm_id).fetch_optional(&mut *transaction).await.map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let Some((key_id, kid, encrypted, nonce, backend_ref)) = key else {
        return Err(OAuthError::direct(
            "server_error",
            StatusCode::INTERNAL_SERVER_ERROR,
        ));
    };
    let now = state.now();
    let expires_at = now + chrono::Duration::seconds(ttl);
    let header = serde_json::json!({"alg":"ES256","typ":"JWT","kid":kid});
    let jti = new_id("jti");
    let mut claims = serde_json::json!({"iss":issuer,"sub":client_id,"client_id":client_id,"client_principal":true,"authz_model":AUTHORIZATION_MODEL,"realm_id":realm_id,"aud":audiences,"scope":scopes.join(" "),"iat":now.timestamp(),"exp":expires_at.timestamp(),"jti":jti});
    if let Some(jkt) = dpop_jkt {
        claims["cnf"] = serde_json::json!({"jkt":jkt});
    }
    let input =
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| OAuthError::direct(
                "server_error",
                StatusCode::INTERNAL_SERVER_ERROR
            ))?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|_| OAuthError::direct(
                "server_error",
                StatusCode::INTERNAL_SERVER_ERROR
            ))?)
        );
    let signature = state
        .key_backend()
        .ok_or_else(|| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?
        .sign_es256(&backend_ref, &encrypted, &nonce, input.as_bytes())
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));
    sqlx::query("INSERT INTO issued_tokens(authz_model,id, realm_id, client_id, realm_user_id, grant_type, scopes, signing_key_id, access_token_expires_at, client_principal, token_id) VALUES('resource_scopes_v1',$1,$2,$3,NULL,'client_credentials',$4,$5,$6,TRUE,$7)")
        .bind(new_id("itk")).bind(realm_id).bind(client_id).bind(&scopes).bind(key_id).bind(expires_at).bind(jti).execute(&mut *transaction).await.map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    plane_audit::append(
        &mut transaction,
        AuditActor::Anonymous(AuditPlane::Application),
        AuditEvent::new(
            "token.client_credentials.issued",
            AuditTarget::new("oauth_client", client_id)
                .in_realm(realm_id)
                .for_client(client_id),
        ),
    )
    .await
    .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    transaction
        .commit()
        .await
        .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(TokenResponse {
        access_token: token,
        token_type: "Bearer",
        expires_in: ttl,
        refresh_token: None,
        scope: scopes.join(" "),
        id_token: None,
    })
}

/// RFC 7009 token revocation. Revokes the presented refresh token's entire rotation family - every
/// generation, not just the one presented - since a leaked or no-longer-needed grant should not
/// remain redeemable through an earlier or later generation either.
///
/// Per RFC 7009 §2.2, the response never signals whether the token was valid, already revoked,
/// expired, owned by a different Client, or unrecognized: every one of those cases returns the
/// same success response, so the endpoint cannot be used to probe token validity or ownership.
#[utoipa::path(post, path = "/realms/{realm_slug}/oauth/revoke", params(("realm_slug" = String, Path)), request_body(content = crate::contracts::oauth::TokenRevocationRequest, content_type = "application/x-www-form-urlencoded"), responses((status = 200, description = "Success"), (status = 400, description = "OAuth error", body = crate::contracts::oauth::OAuthErrorResponse), (status = 401, description = "Client authentication failed", body = crate::contracts::oauth::OAuthErrorResponse)), security(("clientBasic" = []), ()))]
async fn revoke(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    headers: HeaderMap,
    form: Result<Form<crate::contracts::oauth::TokenRevocationRequest>, FormRejection>,
) -> Result<Response, OAuthError> {
    let server_error = || OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR);
    let Form(request) =
        form.map_err(|_| OAuthError::direct("invalid_request", StatusCode::BAD_REQUEST))?;
    let realm_id = active_realm_id(state.db(), &realm_slug)
        .await
        .map_err(|_| server_error())?
        .ok_or_else(|| OAuthError::direct("invalid_client", StatusCode::UNAUTHORIZED))?;
    require_protocol_issuance_ready(&state, &realm_id).await?;
    let (authenticated_client_id, _client) =
        authenticate_realm_client(&state, &realm_id, &headers, request.client_id.as_deref())
            .await?;

    let verifier = refresh_verifier(&state, &request.token.0).map_err(|_| server_error())?;
    let mut transaction = state.db().begin().await.map_err(|_| server_error())?;

    let owner: Option<(String, String)> = sqlx::query_as(
        "SELECT t.family_id, f.client_id
         FROM refresh_tokens t
         JOIN refresh_families f ON f.id = t.family_id
         WHERE t.token_verifier=$1 AND f.realm_id=$2
         FOR UPDATE OF t, f",
    )
    .bind(&verifier)
    .bind(&realm_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| server_error())?;

    // An unrecognized token or one owned by a different Client both fall through here without
    // revoking anything - the uniform response above is what keeps that invisible to the caller.
    if let Some((family_id, owning_client_id)) = owner
        && owning_client_id == authenticated_client_id
    {
        sqlx::query(
            "UPDATE refresh_tokens
             SET revoked_at=NOW(), revocation_reason='client_requested'
             WHERE family_id=$1 AND revoked_at IS NULL",
        )
        .bind(&family_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;
    }

    // Machine access tokens are independently revocable (they have no refresh family). We only
    // accept a token whose signature verifies in this Realm and whose persisted client principal
    // belongs to the authenticated Client; every other value keeps RFC 7009's uniform success.
    if let Some(claims) = verify_realm_jwt(&state, &mut *transaction, &realm_id, &request.token.0)
        .await
        .map_err(|_| server_error())?
        && claims
            .get("client_principal")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && claims.get("client_id").and_then(serde_json::Value::as_str)
            == Some(authenticated_client_id.as_str())
        && let Some(jti) = claims.get("jti").and_then(serde_json::Value::as_str)
    {
        sqlx::query(
            "UPDATE issued_tokens SET revoked_at=NOW()
             WHERE realm_id=$1 AND client_id=$2 AND token_id=$3
               AND client_principal=TRUE AND revoked_at IS NULL",
        )
        .bind(&realm_id)
        .bind(&authenticated_client_id)
        .bind(jti)
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;
    }

    transaction.commit().await.map_err(|_| server_error())?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((StatusCode::OK, headers).into_response())
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[schema(as = OAuthIntrospectRequest)]
struct IntrospectRequest {
    token: String,
    #[serde(default)]
    client_id: Option<String>,
}

/// RFC 7662 introspection. Authenticates the caller first (4.3), then verifies the presented
/// access token locally rather than trusting its own claims: a token that fails verification,
/// has expired, or belongs to a refresh-token family that was revoked is `active: false` even
/// though the JWT's own `exp` has not passed - this is what gives a resource server real-time
/// revocation visibility beyond trusting the token's stated expiry (design.md's risk mitigation
/// for family-scoped revocation).
#[utoipa::path(post, path = "/realms/{realm_slug}/oauth/introspect", params(("realm_slug" = String, Path)), request_body(content = IntrospectRequest, content_type = "application/x-www-form-urlencoded"), responses((status = 200, description = "Success", body = crate::contracts::oauth::TokenIntrospectionResponse), (status = 400, description = "OAuth error", body = crate::contracts::oauth::OAuthErrorResponse), (status = 401, description = "Client authentication failed", body = crate::contracts::oauth::OAuthErrorResponse)), security(("clientBasic" = []), ()))]
async fn introspect(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    headers: HeaderMap,
    form: Result<Form<IntrospectRequest>, FormRejection>,
) -> Result<Response, OAuthError> {
    let server_error = || OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR);
    let Form(request) =
        form.map_err(|_| OAuthError::direct("invalid_request", StatusCode::BAD_REQUEST))?;
    let realm_id = active_realm_id(state.db(), &realm_slug)
        .await
        .map_err(|_| server_error())?
        .ok_or_else(|| OAuthError::direct("invalid_client", StatusCode::UNAUTHORIZED))?;
    // Existing tokens still need online status when issuance becomes unready
    // (for example after disabling the last active User). No token is issued here.
    // Authentication happens before the token is evaluated at all (4.3): an unauthenticated
    // caller never reaches the verification below.
    authenticate_realm_client(&state, &realm_id, &headers, request.client_id.as_deref()).await?;

    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    let inactive = crate::contracts::oauth::TokenIntrospectionResponse {
        authz_model: None,
        active: false,
        scope: None,
        client_id: None,
        sub: None,
        exp: None,
        iat: None,
        aud: None,
    };

    // Scoping key lookup to the caller's own realm is what makes a token issued by a different
    // realm fail verification here rather than needing an explicit cross-realm check (4.2): a
    // signature made under another realm's key never verifies against this realm's keys.
    let Some(claims) = verify_realm_jwt(&state, state.db(), &realm_id, &request.token)
        .await
        .map_err(|_| server_error())?
    else {
        return Ok((response_headers, Json(inactive)).into_response());
    };

    if claims
        .get("authz_model")
        .and_then(serde_json::Value::as_str)
        != Some(AUTHORIZATION_MODEL)
    {
        return Ok((response_headers, Json(inactive)).into_response());
    }
    if !access_token_is_live(&state, &realm_id, &claims)
        .await
        .map_err(|_| server_error())?
    {
        return Ok((response_headers, Json(inactive)).into_response());
    }

    let audience = claims.get("aud").and_then(|value| {
        value
            .as_array()
            .and_then(|values| values.first())
            .and_then(serde_json::Value::as_str)
            .or_else(|| value.as_str())
            .map(str::to_owned)
    });
    let active = crate::contracts::oauth::TokenIntrospectionResponse {
        authz_model: Some(AUTHORIZATION_MODEL.into()),
        active: true,
        scope: claims
            .get("scope")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        client_id: claims
            .get("client_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        sub: claims
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        exp: claims.get("exp").and_then(serde_json::Value::as_i64),
        iat: claims.get("iat").and_then(serde_json::Value::as_i64),
        aud: audience,
    };
    Ok((response_headers, Json(active)).into_response())
}

/// Online validation requires the original Realm/client/subject/session family to remain live.
/// Offline JWT verifiers continue to rely on expiry and cannot observe this database state.
async fn access_token_is_live(
    state: &AppState,
    realm_id: &str,
    claims: &serde_json::Value,
) -> Result<bool, KernelError> {
    let Some(client) = claims.get("client_id").and_then(serde_json::Value::as_str) else {
        return Ok(false);
    };
    if claims
        .get("client_principal")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        let Some(jti) = claims.get("jti").and_then(serde_json::Value::as_str) else {
            return Ok(false);
        };
        return Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM issued_tokens i JOIN oauth_clients c ON c.realm_id=i.realm_id AND c.id=i.client_id JOIN realms r ON r.id=i.realm_id WHERE i.realm_id=$1 AND i.client_id=$2 AND i.token_id=$3 AND i.client_principal AND i.revoked_at IS NULL AND i.access_token_expires_at>$4 AND c.status='active' AND r.status='active')").bind(realm_id).bind(client).bind(jti).bind(state.now()).fetch_one(state.db()).await?);
    }
    let Some((family, user)) = claims
        .get("family_id")
        .and_then(serde_json::Value::as_str)
        .zip(claims.get("sub").and_then(serde_json::Value::as_str))
    else {
        return Ok(false);
    };
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM refresh_families f JOIN realm_user_sessions s ON s.realm_id=f.realm_id AND s.realm_user_id=f.realm_user_id AND s.id=f.realm_user_session_id JOIN realm_users u ON u.realm_id=f.realm_id AND u.id=f.realm_user_id JOIN oauth_clients c ON c.realm_id=f.realm_id AND c.id=f.client_id JOIN realms r ON r.id=f.realm_id WHERE f.realm_id=$1 AND f.client_id=$2 AND f.realm_user_id=$3 AND f.id=$4 AND f.status='active' AND s.revoked_at IS NULL AND s.expires_at>$5 AND s.security_revision=u.security_revision AND u.status='active' AND c.status='active' AND r.status='active' AND NOT EXISTS(SELECT 1 FROM refresh_tokens t WHERE t.realm_id=f.realm_id AND t.family_id=f.id AND t.revoked_at IS NOT NULL) AND realm_session_method_live(s.id,$5))").bind(realm_id).bind(client).bind(user).bind(family).bind(state.now()).fetch_one(state.db()).await?)
}

/// Verifies a compact ES256 JWT against one of the realm's active or retiring verification keys —
/// the same key-selection query `jwks()` publishes from — and returns its decoded claims if the
/// signature verifies and `exp` has not passed. Used by both introspection and UserInfo so neither
/// has to call out to its own discovery/JWKS endpoint to verify a token it was itself involved in
/// issuing.
async fn verify_realm_jwt<'e>(
    state: &AppState,
    executor: impl sqlx::PgExecutor<'e>,
    realm_id: &str,
    token: &str,
) -> Result<Option<serde_json::Value>, KernelError> {
    let Some((signing_input, signature)) = token.rsplit_once('.') else {
        return Ok(None);
    };
    let Some((_, payload)) = signing_input.split_once('.') else {
        return Ok(None);
    };
    let (Ok(signature_bytes), Ok(claims_bytes)) = (
        URL_SAFE_NO_PAD.decode(signature),
        URL_SAFE_NO_PAD.decode(payload),
    ) else {
        return Ok(None);
    };
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&claims_bytes) else {
        return Ok(None);
    };

    let keys: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT public_jwk FROM signing_keys
         WHERE realm_id = $1
           AND (status = 'active'
             OR (status = 'retiring' AND verify_until IS NOT NULL AND verify_until > NOW()))
         ORDER BY created_at, id",
    )
    .bind(realm_id)
    .fetch_all(executor)
    .await?;

    let verified = keys.iter().any(|jwk| {
        let Some(x) = jwk.get("x").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(y) = jwk.get("y").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x), URL_SAFE_NO_PAD.decode(y)) else {
            return false;
        };
        if x.len() != 32 || y.len() != 32 {
            return false;
        }
        let mut point = Vec::with_capacity(65);
        point.push(4u8);
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        ring::signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(signing_input.as_bytes(), &signature_bytes)
            .is_ok()
    });
    if !verified {
        return Ok(None);
    }

    let expires_at = claims.get("exp").and_then(serde_json::Value::as_i64);
    if expires_at.is_none_or(|exp| exp <= state.now().timestamp()) {
        return Ok(None);
    }
    Ok(Some(claims))
}

/// Validates the DPoP proof's ES256 signature and its token-endpoint binding, returning the RFC
/// 7638 JWK thumbprint used as the access-token confirmation claim. The proof is intentionally
/// never stored or logged; the resulting thumbprint is public key material, not a bearer secret.
fn verify_dpop_proof(
    headers: &HeaderMap,
    state: &AppState,
    expected_htu: &str,
) -> Result<String, OAuthError> {
    let invalid = || OAuthError::direct("invalid_request", StatusCode::BAD_REQUEST);
    let proof = headers
        .get("dpop")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 8_192)
        .ok_or_else(invalid)?;
    let mut parts = proof.split('.');
    let (Some(header_part), Some(payload_part), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    let (header_bytes, payload_bytes, signature) = (
        URL_SAFE_NO_PAD.decode(header_part),
        URL_SAFE_NO_PAD.decode(payload_part),
        URL_SAFE_NO_PAD.decode(signature),
    );
    let (Ok(header_bytes), Ok(payload_bytes), Ok(signature)) =
        (header_bytes, payload_bytes, signature)
    else {
        return Err(invalid());
    };
    let (Ok(header), Ok(payload)) = (
        serde_json::from_slice::<serde_json::Value>(&header_bytes),
        serde_json::from_slice::<serde_json::Value>(&payload_bytes),
    ) else {
        return Err(invalid());
    };
    if header.get("alg").and_then(serde_json::Value::as_str) != Some("ES256")
        || header.get("typ").and_then(serde_json::Value::as_str) != Some("dpop+jwt")
        || payload.get("htm").and_then(serde_json::Value::as_str) != Some("POST")
        || payload.get("htu").and_then(serde_json::Value::as_str) != Some(expected_htu)
        || payload
            .get("jti")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|jti| jti.is_empty() || jti.len() > 256)
        || payload
            .get("iat")
            .and_then(serde_json::Value::as_i64)
            .is_none_or(|iat| (state.now().timestamp() - iat).abs() > 300)
    {
        return Err(invalid());
    }
    let Some(jwk) = header.get("jwk") else {
        return Err(invalid());
    };
    let (Some(kty), Some(crv), Some(x), Some(y)) = (
        jwk.get("kty").and_then(serde_json::Value::as_str),
        jwk.get("crv").and_then(serde_json::Value::as_str),
        jwk.get("x").and_then(serde_json::Value::as_str),
        jwk.get("y").and_then(serde_json::Value::as_str),
    ) else {
        return Err(invalid());
    };
    if kty != "EC" || crv != "P-256" {
        return Err(invalid());
    }
    let (Ok(x_bytes), Ok(y_bytes)) = (URL_SAFE_NO_PAD.decode(x), URL_SAFE_NO_PAD.decode(y)) else {
        return Err(invalid());
    };
    if x_bytes.len() != 32 || y_bytes.len() != 32 {
        return Err(invalid());
    }
    let mut public_key = Vec::with_capacity(65);
    public_key.push(4);
    public_key.extend_from_slice(&x_bytes);
    public_key.extend_from_slice(&y_bytes);
    let signing_input = format!("{header_part}.{payload_part}");
    if ring::signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(signing_input.as_bytes(), &signature)
        .is_err()
    {
        return Err(invalid());
    }
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    Ok(URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, canonical.as_bytes())))
}

/// A `WWW-Authenticate` challenge for a missing, expired, or invalid bearer token — RFC 6750's
/// answer to "no claims, and say why" without leaking which of those three it was.
fn bearer_challenge_response(error: &'static str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&format!("Bearer error=\"{error}\"")).unwrap(),
    );
    (StatusCode::UNAUTHORIZED, headers).into_response()
}

/// UserInfo (`GET /realms/{slug}/oidc/userinfo`): returns claims for the bearer token's subject,
/// filtered to what its granted scopes permit. Verifies the token the same way introspection
/// does — locally, against the realm's own signing keys — rather than trusting its claims or
/// calling out to this realm's own discovery endpoint.
#[utoipa::path(get, path = "/realms/{realm_slug}/oidc/userinfo", params(("realm_slug" = String, Path)), responses((status = 200, description = "Success", body = crate::contracts::oauth::UserInfoResponse), (status = 401, description = "Bearer challenge", headers(("WWW-Authenticate" = String))), (status = 403, description = "Insufficient openid scope", headers(("WWW-Authenticate" = String)))), security(("realmBearer" = [])))]
async fn userinfo(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    headers: HeaderMap,
) -> Result<Response, KernelError> {
    let Some(realm_id) = active_realm_id(state.db(), &realm_slug).await? else {
        return Ok(bearer_challenge_response("invalid_token"));
    };
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Ok(bearer_challenge_response("invalid_token"));
    };
    let Some(claims) = verify_realm_jwt(&state, state.db(), &realm_id, token).await? else {
        return Ok(bearer_challenge_response("invalid_token"));
    };

    if claims
        .get("authz_model")
        .and_then(serde_json::Value::as_str)
        != Some(AUTHORIZATION_MODEL)
    {
        return Ok(bearer_challenge_response("invalid_token"));
    }
    if !access_token_is_live(&state, &realm_id, &claims).await? {
        return Ok(bearer_challenge_response("invalid_token"));
    }
    let granted: std::collections::BTreeSet<&str> = claims
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    if !granted.contains("openid") {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"insufficient_scope\", scope=\"openid\""),
        );
        return Ok((StatusCode::FORBIDDEN, headers).into_response());
    }
    let Some(sub) = claims.get("sub").and_then(serde_json::Value::as_str) else {
        return Ok(bearer_challenge_response("invalid_token"));
    };

    let mut response = crate::contracts::oauth::UserInfoResponse {
        sub: sub.to_owned(),
        ..Default::default()
    };
    if granted.contains("profile") {
        response.name =
            sqlx::query_scalar("SELECT display_name FROM realm_users WHERE id=$1 AND realm_id=$2")
                .bind(sub)
                .bind(&realm_id)
                .fetch_optional(state.db())
                .await?;
    }
    if granted.contains("email") {
        let identifier: Option<(String, bool)> = sqlx::query_as(
            "SELECT value, verified_at IS NOT NULL
             FROM realm_user_identifiers
             WHERE realm_user_id=$1 AND realm_id=$2 AND kind='email' AND is_primary AND disabled_at IS NULL",
        )
        .bind(sub)
        .bind(&realm_id)
        .fetch_optional(state.db())
        .await?;
        if let Some((email, verified)) = identifier {
            response.email = Some(email);
            response.email_verified = Some(verified);
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(response)).into_response())
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
#[schema(as = OidcLogoutRequest)]
#[into_params(parameter_in = Query)]
struct LogoutRequest {
    #[serde(default)]
    id_token_hint: Option<String>,
    #[serde(default)]
    post_logout_redirect_uri: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

#[utoipa::path(get, path = "/realms/{realm_slug}/oidc/logout", params(("realm_slug" = String, Path), LogoutRequest), responses((status = 200, description = "Success"), (status = 302, description = "Registered post-logout redirect", headers(("Location" = String)))))]
async fn end_session_get(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    Query(query): Query<LogoutRequest>,
) -> Result<Response, KernelError> {
    end_session(&state, &realm_slug, &query).await
}

#[utoipa::path(post, path = "/realms/{realm_slug}/oidc/logout", params(("realm_slug" = String, Path)), request_body(content = LogoutRequest, content_type = "application/x-www-form-urlencoded"), responses((status = 200, description = "Success"), (status = 302, description = "Registered post-logout redirect", headers(("Location" = String)))))]
async fn end_session_post(
    State(state): State<AppState>,
    Path(realm_slug): Path<String>,
    Form(query): Form<LogoutRequest>,
) -> Result<Response, KernelError> {
    end_session(&state, &realm_slug, &query).await
}

/// RP-Initiated Logout (`GET`/`POST /realms/{slug}/oidc/logout`). Never reveals whether the
/// presented `id_token_hint` named an active session, a session that had already ended, or no
/// Realm User at all - every one of those completes the same way, and only a successfully
/// identified Client with a matching registered `post_logout_redirect_uri` gets a redirect back.
async fn end_session(
    state: &AppState,
    realm_slug: &str,
    query: &LogoutRequest,
) -> Result<Response, KernelError> {
    let realm_id = active_realm_id(state.db(), realm_slug).await?;
    let claims = match (&realm_id, query.id_token_hint.as_deref()) {
        (Some(realm_id), Some(hint)) => verify_realm_jwt(state, state.db(), realm_id, hint).await?,
        _ => None,
    };

    if let (Some(realm_id), Some(claims)) = (&realm_id, &claims)
        && let Some(sub) = claims.get("sub").and_then(serde_json::Value::as_str)
    {
        let mut transaction = state.db().begin().await?;
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(realm_id)
            .execute(&mut *transaction)
            .await?;
        let session_ids: Vec<String> = sqlx::query_scalar(
            "UPDATE realm_user_sessions
             SET revoked_at=NOW(), revocation_reason='logout'
             WHERE realm_id=$1 AND realm_user_id=$2 AND revoked_at IS NULL
             RETURNING id",
        )
        .bind(realm_id)
        .bind(sub)
        .fetch_all(&mut *transaction)
        .await?;
        if !session_ids.is_empty() {
            sqlx::query(
                "UPDATE refresh_families
                 SET status='revoked', revoked_at=NOW(), revocation_reason='logout'
                 WHERE realm_user_session_id=ANY($1) AND status='active'",
            )
            .bind(&session_ids)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
    }

    // A redirect requires a Client the hint actually identified (its `aud`) and an exact match
    // against that Client's own registered URIs - the same non-open-redirect rule `authorize`
    // enforces. A hint that failed to verify identifies no Client, so it never redirects.
    if let (Some(realm_id), Some(claims), Some(redirect_uri)) = (
        &realm_id,
        &claims,
        query.post_logout_redirect_uri.as_deref(),
    ) && let Some(client_id) = claims.get("aud").and_then(serde_json::Value::as_str)
    {
        let registered: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM client_redirect_uris
                WHERE realm_id=$1 AND client_id=$2 AND redirect_uri=$3
             )",
        )
        .bind(realm_id)
        .bind(client_id)
        .bind(redirect_uri)
        .fetch_one(state.db())
        .await?;
        if registered {
            let mut location = redirect_uri.to_owned();
            if let Some(state_param) = &query.state {
                let separator = if location.contains('?') { '&' } else { '?' };
                location = format!(
                    "{location}{separator}state={}",
                    urlencoding_encode(state_param)
                );
            }
            let mut headers = HeaderMap::new();
            headers.insert(
                header::LOCATION,
                HeaderValue::from_str(&location).map_err(|_| KernelError::Internal)?,
            );
            return Ok((StatusCode::FOUND, headers).into_response());
        }
    }

    Ok((StatusCode::OK, "logged out").into_response())
}

async fn require_protocol_issuance_ready(
    state: &AppState,
    realm_id: &str,
) -> Result<(), OAuthError> {
    match protocol_issuance_ready(state.db(), realm_id).await {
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
    let is_client_credentials = request.grant_type == "client_credentials";
    let (client_id, client) =
        match authenticate_realm_client(state, realm_id, headers, request.client_id.as_deref())
            .await
        {
            Ok(resolved) => resolved,
            Err(err) => {
                if is_client_credentials {
                    audit_client_credentials_auth_failure(
                        state,
                        realm_id,
                        headers,
                        request.client_id.as_deref(),
                    )
                    .await?;
                }
                return Err(err);
            }
        };
    let grant_allowed = client
        .grant_types
        .iter()
        .any(|grant| grant == &request.grant_type);
    let grant_implemented = matches!(
        request.grant_type.as_str(),
        "authorization_code" | "refresh_token" | "client_credentials"
    );
    let pkce_satisfied = request.grant_type != "authorization_code" || client.require_pkce;
    if (grant_implemented && !grant_allowed) || !pkce_satisfied {
        if is_client_credentials {
            audit_client_credentials_denied(state, realm_id, &client_id, "invalid_client").await?;
        }
        return Err(OAuthError::direct(
            "invalid_client",
            StatusCode::UNAUTHORIZED,
        ));
    }
    Ok(client_id)
}

/// Attributes a client-credentials authentication failure to a Client only when the attempted
/// `client_id` actually resolves in this Realm; an unresolved id has no target to audit.
async fn audit_client_credentials_auth_failure(
    state: &AppState,
    realm_id: &str,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
) -> Result<(), OAuthError> {
    let Some(client_id) = attempted_client_id(headers, body_client_id) else {
        return Ok(());
    };
    let exists: Option<(String,)> =
        sqlx::query_as("SELECT id FROM oauth_clients WHERE realm_id=$1 AND id=$2")
            .bind(realm_id)
            .bind(&client_id)
            .fetch_optional(state.db())
            .await
            .map_err(|_| OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR))?;
    if exists.is_some() {
        audit_client_credentials_denied(state, realm_id, &client_id, "invalid_client").await?;
    }
    Ok(())
}

/// Extracts the `client_id` a token request attempted to authenticate as, from HTTP Basic
/// credentials or the request body, without validating it — used only to decide whether a
/// denied client-credentials attempt has a real Client to attribute an audit event to.
fn attempted_client_id(headers: &HeaderMap, body_client_id: Option<&str>) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|decoded| decoded.split_once(':').map(|(id, _)| id.to_owned()))
        .or_else(|| body_client_id.map(str::to_owned))
}

/// Resolves and authenticates the Client making the request, via HTTP Basic (confidential Clients)
/// or a body-supplied `client_id` (public Clients using the `none` auth method) — the two
/// client-authentication shapes a realm's Clients can register.
///
/// Shared by every endpoint that authenticates as a realm Client: the token endpoint
/// ([`authenticate_client`]) layers its own grant-type/PKCE check on top; revocation and
/// introspection, which have no grant type, use this directly.
async fn authenticate_realm_client(
    state: &AppState,
    realm_id: &str,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
) -> Result<(String, EligibleClient), OAuthError> {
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

    let client_id = match (&basic, body_client_id) {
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

    match (
        client.client_type.as_str(),
        client.token_endpoint_auth_method.as_str(),
        basic,
    ) {
        ("public", "none", None) => Ok((client_id, client)),
        ("confidential", "client_secret_basic", Some((basic_id, secret))) => {
            let valid = verify_client_secret_for_client(state, realm_id, Some(&basic_id), &secret)
                .await
                .map_err(|_| {
                    OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR)
                })?;
            if valid {
                Ok((client_id, client))
            } else {
                Err(invalid())
            }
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
pub(crate) fn client_secret_verifier(
    state: &AppState,
    secret: &[u8],
) -> Result<Vec<u8>, KernelError> {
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
    headers: &HeaderMap,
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

    if !scope_authority::lock_realm(&mut transaction, realm_id)
        .await
        .map_err(|_| server_error())?
    {
        return Err(invalid_grant());
    }
    let row: Option<AuthorizationCodeRow> = sqlx::query_as(
        "SELECT id, realm_id, client_id, realm_user_id, realm_user_session_id, redirect_uri,
                scopes, expires_at, consumed_at, code_challenge, scope_bindings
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

    if !scope_authority::delegated_scopes(
        &mut transaction,
        realm_id,
        authenticated_client_id,
        &row.realm_user_id,
        &row.scopes,
        &row.scope_bindings,
    )
    .await
    .map_err(|_| server_error())?
    {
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
            id, realm_id, client_id, realm_user_id, realm_user_session_id, scopes, status, scope_bindings
         ) VALUES($1, $2, $3, $4, $5, $6, 'active',$7)",
    )
    .bind(&family_id)
    .bind(&row.realm_id)
    .bind(&row.client_id)
    .bind(&row.realm_user_id)
    .bind(&row.realm_user_session_id)
    .bind(&row.scopes)
    .bind(sqlx::types::Json(&row.scope_bindings))
    .execute(&mut *transaction)
    .await
    .map_err(|_| server_error())?;

    let issued = issue(
        state,
        &mut transaction,
        headers,
        &row.realm_id,
        &row.client_id,
        &row.realm_user_id,
        &row.realm_user_session_id,
        &family_id,
        1,
        &row.scopes,
        "authorization_code",
    )
    .await?;

    transaction.commit().await.map_err(|_| server_error())?;
    Ok(issued)
}

/// Rotates a refresh token, revoking the whole family on replay.
async fn rotate_refresh(
    state: &AppState,
    headers: &HeaderMap,
    realm_id: &str,
    authenticated_client_id: &str,
    request: &TokenRequest,
) -> Result<TokenResponse, OAuthError> {
    let server_error = || OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR);
    let invalid_grant = || OAuthError::direct("invalid_grant", StatusCode::BAD_REQUEST);

    let presented = request.refresh_token.as_deref().ok_or_else(invalid_grant)?;
    let verifier = refresh_verifier(state, presented).map_err(|_| server_error())?;
    let mut transaction = state.db().begin().await.map_err(|_| server_error())?;

    if !scope_authority::lock_realm(&mut transaction, realm_id)
        .await
        .map_err(|_| server_error())?
    {
        return Err(invalid_grant());
    }
    let row: Option<RefreshTokenRow> = sqlx::query_as(
        "SELECT t.id AS token_id, t.family_id, t.generation, t.consumed_at, t.revoked_at,
                t.expires_at, f.realm_id, f.client_id, f.realm_user_id, f.realm_user_session_id,
                f.scopes, f.status AS family_status, f.scope_bindings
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
        || row.revoked_at.is_some()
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

    let scopes = match &request.scope {
        Some(value) => value
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        None => row.scopes.clone(),
    };
    let unique: std::collections::BTreeSet<_> = scopes.iter().collect();
    if unique.len() != scopes.len() || scopes.iter().any(|scope| !row.scopes.contains(scope)) {
        return Err(OAuthError::direct("invalid_scope", StatusCode::BAD_REQUEST));
    }
    if !scope_authority::delegated_scopes(
        &mut transaction,
        realm_id,
        authenticated_client_id,
        &row.realm_user_id,
        &scopes,
        &row.scope_bindings,
    )
    .await
    .map_err(|_| server_error())?
    {
        return Err(invalid_grant());
    }
    let bindings: Vec<_> = row
        .scope_bindings
        .iter()
        .filter(|binding| scopes.contains(&binding.qualified_name))
        .cloned()
        .collect();
    sqlx::query("UPDATE refresh_families SET scopes=$2,scope_bindings=$3 WHERE id=$1")
        .bind(&row.family_id)
        .bind(&scopes)
        .bind(sqlx::types::Json(&bindings))
        .execute(&mut *transaction)
        .await
        .map_err(|_| server_error())?;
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
        headers,
        &row.realm_id,
        &row.client_id,
        &row.realm_user_id,
        &row.realm_user_session_id,
        &row.family_id,
        row.generation + 1,
        &scopes,
        "refresh_token",
    )
    .await?;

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
              AND realm_session_method_live(s.id,$3)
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
///
/// DPoP policy is resolved and enforced here — not in per-grant callers — so every grant that
/// reaches this function (authorization-code, refresh, and by extension any future grant) runs
/// the same check `issue_client_credentials` runs for the client-credentials grant. A second,
/// grant-specific copy of this logic is exactly how the enforcement gap this closes was created.
#[allow(clippy::too_many_arguments)]
async fn issue(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    headers: &HeaderMap,
    realm_id: &str,
    client_id: &str,
    realm_user_id: &str,
    session_id: &str,
    family_id: &str,
    generation: i32,
    scopes: &[String],
    grant_type: &str,
) -> Result<TokenResponse, OAuthError> {
    let server_error = || OAuthError::direct("server_error", StatusCode::INTERNAL_SERVER_ERROR);

    require_protocol_issuance_ready(state, realm_id).await?;
    let (slug, security): (String, serde_json::Value) =
        sqlx::query_as("SELECT slug, security_config FROM realms WHERE id=$1")
            .bind(realm_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|_| server_error())?;
    let issuer = state.security().realm_issuer(&slug);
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

    let client_require_dpop: bool =
        sqlx::query_scalar("SELECT require_dpop FROM oauth_clients WHERE realm_id=$1 AND id=$2")
            .bind(realm_id)
            .bind(client_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|_| server_error())?;
    let realm_requires_dpop = matches!(
        security
            .get("dpop_policy")
            .and_then(serde_json::Value::as_str),
        Some("required") | Some("required_for_agents")
    );
    let resource_requires_dpop: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM scopes s
            JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id
            WHERE s.realm_id=$1 AND (r.slug || ':' || s.name)=ANY($2) AND r.require_dpop=TRUE AND r.status='active'
         )",
    )
    .bind(realm_id)
    .bind(scopes)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| server_error())?;
    let dpop_jkt = if client_require_dpop || realm_requires_dpop || resource_requires_dpop {
        Some(verify_dpop_proof(
            headers,
            state,
            &format!("{}/oauth/token", issuer.trim_end_matches('/')),
        )?)
    } else {
        None
    };

    let audiences: Vec<String> = if scopes.is_empty() {
        vec![client_id.to_owned()]
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT r.audience
             FROM scopes s
             JOIN resource_servers r
               ON r.realm_id=s.realm_id AND r.id=s.resource_server_id AND r.status='active'
             WHERE s.realm_id=$1 AND (r.slug || ':' || s.name)=ANY($2)
             ORDER BY r.audience",
        )
        .bind(realm_id)
        .bind(scopes)
        .fetch_all(&mut **transaction)
        .await
        .map_err(|_| server_error())?
    };

    let key: Option<SigningKeyRow> = sqlx::query_as(
        "SELECT id, kid, COALESCE(encrypted_private_key,''::bytea), COALESCE(encryption_nonce,''::bytea), backend_ref FROM signing_keys
         WHERE realm_id=$1 AND status='active' AND not_before <= NOW()
           AND (sign_until IS NULL OR sign_until > NOW())
         ORDER BY not_before DESC
         LIMIT 1",
    )
    .bind(realm_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| server_error())?;
    // No signing key means the Realm is not ready to issue. Readiness gates this at 9.10; the
    // failure here is the backstop.
    let (key_id, kid, encrypted, nonce, backend_ref) = key.ok_or_else(server_error)?;

    let backend = state.key_backend().ok_or_else(server_error)?;

    let now = state.now();
    let expires_at = now + chrono::Duration::seconds(ttl);
    let jti = new_id("jti");
    let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
    let mut claims = serde_json::json!({
        "iss": issuer,
        "sub": realm_user_id,
        "realm_id": realm_id,
        "aud": audiences,
        "client_id": client_id,
        "exp": expires_at.timestamp(),
        "iat": now.timestamp(),
        "jti": jti,
        "scope": scopes.join(" "),
        "authz_model": AUTHORIZATION_MODEL,
        // Carried so introspection can give real-time revocation visibility: the family this
        // token's refresh lineage belongs to, checked against `refresh_families.status` rather
        // than trusted from the token's own (otherwise self-contained) claims.
        "family_id": family_id,
    });
    if let Some(jkt) = &dpop_jkt {
        claims["cnf"] = serde_json::json!({"jkt": jkt});
    }

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| server_error())?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|_| server_error())?)
    );
    let signature = backend
        .sign_es256(&backend_ref, &encrypted, &nonce, signing_input.as_bytes())
        .await
        .map_err(|_| server_error())?;
    let access_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

    // ID token construction sits next to the access-token claims block and reuses the same fetched
    // signing key (design.md decision 1), gated on the `openid` scope. `auth_time` comes from the
    // session's own `authenticated_at` - the moment the subject originally authenticated - which
    // stays fixed for the family's whole lifetime, so a refresh renews the ID token without moving
    // `auth_time` to the refresh time.
    let id_token = if scopes.iter().any(|scope| scope == "openid") {
        let auth_time: DateTime<Utc> =
            sqlx::query_scalar("SELECT authenticated_at FROM realm_user_sessions WHERE id=$1")
                .bind(session_id)
                .fetch_one(&mut **transaction)
                .await
                .map_err(|_| server_error())?;
        let id_claims = serde_json::to_value(crate::contracts::oauth::IdTokenClaims {
            iss: issuer.clone(),
            sub: realm_user_id.to_owned(),
            aud: client_id.to_owned(),
            exp: expires_at.timestamp(),
            iat: now.timestamp(),
            auth_time: auth_time.timestamp(),
        })
        .map_err(|_| server_error())?;
        let id_signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| server_error())?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&id_claims).map_err(|_| server_error())?)
        );
        let id_signature = backend
            .sign_es256(
                &backend_ref,
                &encrypted,
                &nonce,
                id_signing_input.as_bytes(),
            )
            .await
            .map_err(|_| server_error())?;
        Some(format!(
            "{id_signing_input}.{}",
            URL_SAFE_NO_PAD.encode(id_signature)
        ))
    } else {
        None
    };

    let refresh =
        generate_handle(&mut |buf| state.fill_random(buf), "rtk").map_err(|_| server_error())?;
    let refresh_digest = refresh_verifier(state, &refresh).map_err(|_| server_error())?;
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
    .await
    .map_err(|_| server_error())?;

    // Evidence only: no token material, not even a digest.
    sqlx::query(
        "INSERT INTO issued_tokens(
            authz_model,id, realm_id, client_id, realm_user_id, grant_type, scopes, signing_key_id,
            refresh_family_id, access_token_expires_at
         ) VALUES('resource_scopes_v1',$1, $2, $3, $4, $5, $6, $7, $8, $9)",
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
    .await
    .map_err(|_| server_error())?;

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
    .await
    .map_err(|_| server_error())?;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ttl,
        refresh_token: Some(refresh),
        scope: scopes.join(" "),
        id_token,
    })
}

type SigningKeyRow = (String, String, Vec<u8>, Vec<u8>, String);

/// Bind upstream login to an existing Realm authorization interaction without trusting browser context.
pub(crate) async fn federation_interaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    realm: &str,
    handle: &str,
) -> Result<String, KernelError> {
    let row = load_interaction(tx, state, handle).await?;
    if row.realm_id != realm || row.stage != "awaiting_login" {
        return Err(KernelError::invalid_credentials());
    }
    Ok(row.id)
}
pub(crate) async fn complete_federation_interaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    realm: &str,
    id: &str,
    user: &str,
    session: &str,
) -> Result<String, KernelError> {
    let row:Option<InteractionRow>=sqlx::query_as("SELECT id,realm_id,client_id,redirect_uri,requested_scope,client_state,code_challenge,stage,realm_user_id,realm_user_session_id,expires_at,consumed_at,scope_bindings FROM authorization_interactions WHERE realm_id=$1 AND id=$2 FOR UPDATE")
        .bind(realm).bind(id).fetch_optional(&mut **tx).await?;
    let row = row.ok_or_else(KernelError::invalid_credentials)?;
    if row.stage != "awaiting_login" || row.consumed_at.is_some() || row.expires_at <= state.now() {
        return Err(KernelError::invalid_credentials());
    }
    require_interaction_eligibility(tx, &row, user).await?;
    let handle = generate_handle(&mut |b| state.fill_random(b), "aix")?;
    sqlx::query("UPDATE authorization_interactions SET stage='awaiting_consent',realm_user_id=$3,realm_user_session_id=$4,handle_verifier=$5,updated_at=NOW() WHERE realm_id=$1 AND id=$2")
        .bind(realm).bind(id).bind(user).bind(session).bind(interaction_verifier(state,&handle)?).execute(&mut **tx).await?;
    Ok(handle)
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

    use super::{AUTHORIZATION_MODEL, client_secret_verifier, public_router};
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
        let mut config = SecurityConfig::for_tests("test");
        config.public_protocol_origin = Some(Url::parse("https://oauth.example.test/").unwrap());
        let state = AppState::from_config(pool, config).with_communication(communication);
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
        let encoded = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.extend_pairs(fields.iter().copied());
            serializer.finish()
        };
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        app.clone()
            .oneshot(request.body(Body::from(encoded)).unwrap())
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

    /// Runs the full authorization-code flow to a token response, returning the issued refresh
    /// token. Every revocation/introspection test needs one of these to act on.
    async fn acquire_refresh_token(fixture: &Fixture) -> String {
        acquire_tokens(fixture).await.1
    }

    /// Runs the full authorization-code flow to a token response, returning `(access_token,
    /// refresh_token)`. Introspection tests need the access token; revocation tests need the
    /// refresh token; most need only one or the other, hence the thin `acquire_refresh_token`
    /// wrapper above.
    async fn acquire_tokens(fixture: &Fixture) -> (String, String) {
        let (_, handle) = start_authorization(fixture).await;
        assert_eq!(
            login_interaction(fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(fixture, &handle).await;
        let response = send_form(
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
        assert_eq!(response.status(), StatusCode::OK);
        let response: Value = decode(response).await;
        (
            response["access_token"].as_str().unwrap().to_owned(),
            response["refresh_token"].as_str().unwrap().to_owned(),
        )
    }

    /// Runs the full authorization-code flow with an explicit scope string, returning the decoded
    /// token response. `openid`-scope tests need to request it explicitly; every other test uses
    /// [`acquire_tokens`]'s fixed `api:read`.
    async fn acquire_token_response_with_scope(fixture: &Fixture, scope: &str) -> Value {
        let response = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(fixture, &fixture.redirect_uri, scope, "S256"),
            None,
            None,
        )
        .await;

        let handle = Url::parse(
            response
                .headers()
                .get(header::LOCATION)
                .expect("hosted login redirect")
                .to_str()
                .unwrap(),
        )
        .unwrap()
        .query_pairs()
        .find_map(|(name, value)| (name == "interaction").then(|| value.into_owned()))
        .expect("opaque interaction handle");
        assert_eq!(
            login_interaction(fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(fixture, &handle).await;
        let response = send_form(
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
        assert_eq!(response.status(), StatusCode::OK);
        decode(response).await
    }

    /// Signs an arbitrary claims object as a compact ES256 JWT under the realm's actual active
    /// signing key, so introspection tests can construct a token with a claim (an expired `exp`)
    /// that the real issuance path would never produce, while still being genuinely verifiable.
    async fn sign_test_token(fixture: &Fixture, claims: Value) -> String {
        let (kid, encrypted, nonce, backend_ref): (String, Vec<u8>, Vec<u8>,String) = sqlx::query_as(
            "SELECT kid, COALESCE(encrypted_private_key,''::bytea), COALESCE(encryption_nonce,''::bytea), backend_ref
             FROM signing_keys WHERE realm_id=$1 AND status='active'",
        )
        .bind(&fixture.realm_id)
        .fetch_one(fixture.state.db())
        .await
        .unwrap();
        let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let signature = fixture
            .state
            .key_backend()
            .unwrap()
            .sign_es256(&backend_ref, &encrypted, &nonce, signing_input.as_bytes())
            .await
            .unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    #[tokio::test]
    async fn dpop_proof_requires_an_es256_token_endpoint_binding() {
        use axum::http::HeaderMap;
        use chrono::Utc;
        use ring::{
            rand::SystemRandom,
            signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
        };

        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .unwrap();
        let point = key.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&point[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&point[33..65]);
        let header =
            json!({"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":x,"y":y}});
        let htu = "https://issuer.example.test/oauth/token";
        let payload =
            json!({"htu":htu,"htm":"POST","iat":Utc::now().timestamp(),"jti":"dpop-test"});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        let proof = format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(key.sign(&random, input.as_bytes()).unwrap().as_ref())
        );
        let mut headers = HeaderMap::new();
        headers.insert("dpop", proof.parse().unwrap());
        let state = AppState::test_without_database();
        assert!(super::verify_dpop_proof(&headers, &state, htu).is_ok());
        assert!(
            super::verify_dpop_proof(&headers, &state, "https://other.example.test/oauth/token")
                .is_err()
        );
    }

    /// Builds a fresh, validly-signed DPoP proof bound to `htu`, for tests exercising DPoP
    /// enforcement on grants other than `client_credentials`.
    fn dpop_proof(htu: &str) -> String {
        use ring::{
            rand::SystemRandom,
            signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
        };

        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .unwrap();
        let point = key.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&point[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&point[33..65]);
        let header =
            json!({"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":x,"y":y}});
        let payload = json!({
            "htu":htu,
            "htm":"POST",
            "iat":chrono::Utc::now().timestamp(),
            "jti":URL_SAFE_NO_PAD.encode(x.as_bytes()),
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(key.sign(&random, input.as_bytes()).unwrap().as_ref())
        )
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
                    "name": "OAuth Realm"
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
            "INSERT INTO resource_servers(id,realm_id,name,audience,status,slug)
             VALUES('res_oauth_api',$1,'Example API','https://api.example.test','active','api')",
        )
        .bind(&realm_id)
        .execute(&pool)
        .await
        .unwrap();
        for (id, name) in [("scp_oauth_read", "read"), ("scp_oauth_write", "write")] {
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

        sqlx::query(
            "INSERT INTO realm_roles(id,realm_id,code,name,created_by_user_id)
             VALUES('rrol_oauth_reader',$1,'api_user','API user',$2)",
        )
        .bind(&realm_id)
        .bind(owner_user_id)
        .execute(&pool)
        .await
        .unwrap();
        for scope_id in ["scp_oauth_read", "scp_oauth_write"] {
            sqlx::query("INSERT INTO realm_role_scope_mappings(realm_id,realm_role_id,scope_id) VALUES($1,'rrol_oauth_reader',$2)")
                .bind(&realm_id).bind(scope_id).execute(&pool).await.unwrap();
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
                .generate_es256("oauth-main", &[])
                .await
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

    async fn assert_retirement_invalidates_protocol(pool: PgPool, client: bool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (_, refresh) = acquire_tokens(&fixture).await;
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(&fixture, &handle).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE client_user_mappings SET status='revoked',revoked_at=NOW() WHERE realm_id=$1",
        )
        .bind(&fixture.realm_id)
        .execute(&mut *tx)
        .await
        .unwrap();
        if client {
            sqlx::query("DELETE FROM client_scope_mappings WHERE realm_id=$1")
                .bind(&fixture.realm_id)
                .execute(&mut *tx)
                .await
                .unwrap();
        } else {
            sqlx::query("UPDATE realm_user_role_mappings SET revoked_at=NOW() WHERE realm_id=$1")
                .bind(&fixture.realm_id)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        crate::realm_retirement::retire(
            &mut tx,
            &fixture.realm_id,
            if client {
                &fixture.client_id
            } else {
                &fixture.realm_user_id
            },
            client,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let response = send_form(
            &fixture.app,
            &endpoint,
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
        assert!(response.status().is_client_error());
        let response = send_form(
            &fixture.app,
            &endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert!(response.status().is_client_error());
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM refresh_families WHERE realm_id=$1 AND status='active'",
        )
        .bind(&fixture.realm_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn retired_user_rejects_outstanding_codes_and_refresh(pool: PgPool) {
        assert_retirement_invalidates_protocol(pool, false).await;
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn retired_client_rejects_outstanding_codes_and_refresh(pool: PgPool) {
        assert_retirement_invalidates_protocol(pool, true).await;
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn external_only_oidc_sessions_complete_every_online_token_stage(pool: PgPool) {
        let mut fixture = create_fixture(pool.clone(), true).await;
        let response = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(
                &fixture,
                &fixture.redirect_uri,
                "openid email api:read",
                "S256",
            ),
            None,
            None,
        )
        .await;
        let handle = Url::parse(response.headers()[header::LOCATION].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .find_map(|(k, v)| (k == "interaction").then(|| v.into_owned()))
            .unwrap();
        let rotated = crate::federation::tests::external_oauth_login(
            &mut fixture.state,
            &fixture.realm_id,
            &fixture.realm_user_id,
            &handle,
        )
        .await;
        assert_ne!(handle, rotated);
        assert_eq!(
            send_json(
                &fixture.app,
                Method::GET,
                &format!("/oauth/interaction/{handle}"),
                None,
                None
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let code = approve(&fixture, &rotated).await;
        let response = send_form(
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
        assert_eq!(response.status(), StatusCode::OK);
        let tokens: Value = decode(response).await;
        let refresh = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(refresh.status(), StatusCode::OK);
        let tokens: Value = decode(refresh).await;
        let access = tokens["access_token"].as_str().unwrap();
        assert_eq!(
            get_bearer(&fixture, &fixture.realm_slug, access)
                .await
                .status(),
            StatusCode::OK
        );
        let inspected = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", access), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(inspected).await["active"], true);
        sqlx::query("UPDATE realm_external_identities SET revoked_at=NOW() WHERE id='ext_oauth'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            get_bearer(&fixture, &fixture.realm_slug, access)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let inspected = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", access), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(inspected).await["active"], false);
        let denied = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn client_credentials_is_realm_scoped_revocable_and_never_gains_human_claims(
        pool: PgPool,
    ) {
        let fixture = create_fixture(pool.clone(), true).await;
        let client_id = "cli_machine_protocol";
        sqlx::query(
            "INSERT INTO oauth_clients(id,realm_id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce)
             VALUES($1,$2,'Machine','machine_to_machine','confidential','client_secret_basic',ARRAY['client_credentials'],FALSE)",
        )
        .bind(client_id)
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id)
             VALUES('csm_machine_read',$1,$2,'scp_oauth_read')",
        )
        .bind(&fixture.realm_id)
        .bind(client_id)
        .execute(&pool)
        .await
        .unwrap();
        let credential_id = "crd_machine_protocol";
        let secret = format!("{credential_id}.machine-secret-never-stored");
        sqlx::query(
            "INSERT INTO client_credentials(id,realm_id,client_id,secret_verifier)
             VALUES($1,$2,$3,$4)",
        )
        .bind(credential_id)
        .bind(&fixture.realm_id)
        .bind(client_id)
        .bind(client_secret_verifier(&fixture.state, secret.as_bytes()).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
        );
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);

        let unsupported = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "password")],
            Some(&basic),
        )
        .await;
        let (status, body) = observable(unsupported).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let unsupported: Value = serde_json::from_slice(&body)
            .unwrap_or_else(|error| panic!("invalid OAuth error body {body:?}: {error}"));
        assert_eq!(unsupported["error"], "unsupported_grant_type");

        let omitted = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "client_credentials")],
            Some(&basic),
        )
        .await;
        assert_eq!(
            omitted.status(),
            StatusCode::OK,
            "one allowed scope is unambiguous"
        );
        let omitted: Value = decode(omitted).await;
        assert!(omitted["refresh_token"].is_null());
        assert!(omitted["id_token"].is_null());

        let denied_scope = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "client_credentials"), ("scope", "api:write")],
            Some(&basic),
        )
        .await;
        assert_eq!(denied_scope.status(), StatusCode::BAD_REQUEST);
        let denied_scope: Value = decode(denied_scope).await;
        assert_eq!(denied_scope["error"], "invalid_scope");
        assert_denial_audited(&pool, client_id, "invalid_scope").await;

        let unresolved_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("cli_never_registered:whatever")
        );
        let unresolved = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "client_credentials")],
            Some(&unresolved_basic),
        )
        .await;
        assert_eq!(unresolved.status(), StatusCode::UNAUTHORIZED);
        let unresolved: Value = decode(unresolved).await;
        assert_eq!(unresolved["error"], "invalid_client");
        let unresolved_events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM plane_audit_events WHERE target_id='cli_never_registered'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            unresolved_events, 0,
            "an unresolved client_id has no Client to attribute an audit event to"
        );

        let ungranted = send_form(
            &fixture.app,
            &endpoint,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(ungranted.status(), StatusCode::UNAUTHORIZED);
        let ungranted: Value = decode(ungranted).await;
        assert_eq!(ungranted["error"], "invalid_client");
        assert_denial_audited(&pool, &fixture.client_id, "invalid_client").await;

        sqlx::query("UPDATE oauth_clients SET require_dpop=TRUE WHERE id=$1")
            .bind(client_id)
            .execute(&pool)
            .await
            .unwrap();
        let missing_dpop = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "client_credentials"), ("scope", "api:read")],
            Some(&basic),
        )
        .await;
        assert_eq!(missing_dpop.status(), StatusCode::BAD_REQUEST);
        let missing_dpop: Value = decode(missing_dpop).await;
        assert_eq!(missing_dpop["error"], "invalid_request");
        assert_denial_audited(&pool, client_id, "invalid_dpop_proof").await;
        sqlx::query("UPDATE oauth_clients SET require_dpop=FALSE WHERE id=$1")
            .bind(client_id)
            .execute(&pool)
            .await
            .unwrap();

        let issued = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "client_credentials"), ("scope", "api:read")],
            Some(&basic),
        )
        .await;
        assert_eq!(issued.status(), StatusCode::OK);
        let issued: Value = decode(issued).await;
        let token = issued["access_token"].as_str().unwrap().to_owned();
        let payload = token.split('.').nth(1).unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(claims["sub"], client_id);
        assert_eq!(claims["client_principal"], true);
        assert_eq!(claims["scope"], "api:read");
        assert_eq!(claims["aud"], json!(["https://api.example.test"]));
        for forbidden in [
            "realm_user_id",
            "roles",
            "permissions",
            "family_id",
            "session_id",
            "refresh_token",
        ] {
            assert!(
                claims.get(forbidden).is_none(),
                "machine token must not contain {forbidden}"
            );
        }
        let issued_event: (String, String, String) = sqlx::query_as(
            "SELECT plane, outcome, metadata::TEXT FROM plane_audit_events
             WHERE event_type='token.client_credentials.issued' AND target_client_id=$1",
        )
        .bind(client_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(issued_event.0, "application");
        assert_eq!(issued_event.1, "succeeded");
        assert!(!issued_event.2.contains(&token));
        assert!(!issued_event.2.contains(&secret));

        let introspected = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", &token)],
            Some(&basic),
        )
        .await;
        assert_eq!(introspected.status(), StatusCode::OK);
        let introspected: Value = decode(introspected).await;
        assert_eq!(introspected["active"], true);

        let revoked = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[("token", &token)],
            Some(&basic),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
        let inactive = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", &token)],
            Some(&basic),
        )
        .await;
        let inactive: Value = decode(inactive).await;
        assert_eq!(inactive["active"], false);

        sqlx::query("UPDATE client_credentials SET revoked_at=NOW() WHERE id=$1")
            .bind(credential_id)
            .execute(&pool)
            .await
            .unwrap();
        let revoked_credential = send_form(
            &fixture.app,
            &endpoint,
            &[("grant_type", "client_credentials"), ("scope", "api:read")],
            Some(&basic),
        )
        .await;
        assert_eq!(revoked_credential.status(), StatusCode::UNAUTHORIZED);
        let revoked_credential: Value = decode(revoked_credential).await;
        assert_eq!(revoked_credential["error"], "invalid_client");
        assert_denial_audited(&pool, client_id, "invalid_client").await;
    }

    /// Asserts exactly one Realm-plane denial event for `client_id` carries `reason`, and that
    /// its metadata contains no secret- or token-shaped material.
    async fn assert_denial_audited(pool: &PgPool, client_id: &str, reason: &str) {
        let events: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT plane, outcome, metadata::TEXT FROM plane_audit_events
             WHERE event_type='token.client_credentials.denied'
               AND target_client_id=$1 AND metadata->>'reason'=$2",
        )
        .bind(client_id)
        .bind(reason)
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected exactly one denial event for {client_id} with reason {reason}, got {events:?}"
        );
        let (plane, outcome, metadata) = &events[0];
        assert_eq!(plane, "application");
        assert_eq!(outcome, "denied");
        assert_eq!(*metadata, format!("{{\"reason\": \"{reason}\"}}"));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn kms_issued_tokens_verify_against_jwks_and_outage_rolls_back_refresh(pool: PgPool) {
        use crate::signing::KeyBackend;
        let mut fixture = create_fixture(pool.clone(), true).await;
        let kms = Arc::new(crate::secret_custody::tests::FakeKms::default());
        let reference = "arn:aws:kms:us-east-1:123456789012:key/sign";
        let backend = Arc::new(crate::signing::KmsKeyBackend {
            transport: kms.clone(),
            keys: vec![reference.into()],
        });
        let generated = backend.generate_es256("oauth-main", &[]).await.unwrap();
        sqlx::query("UPDATE signing_keys SET backend_kind='aws_kms',backend_ref=$1,encrypted_private_key=NULL,encryption_nonce=NULL,public_jwk=$2 WHERE realm_id=$3").bind(reference).bind(generated.public_jwk).bind(&fixture.realm_id).execute(&pool).await.unwrap();
        fixture.state.key_backend = Some(backend);
        fixture.app = crate::app(fixture.state.clone());
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(&fixture, &handle).await;
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let response = send_form(
            &fixture.app,
            &endpoint,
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
        assert_eq!(response.status(), StatusCode::OK);
        let token: Value = decode(response).await;
        let jwks: Value = decode(
            send_json(
                &fixture.app,
                Method::GET,
                &format!("/realms/{}/jwks.json", fixture.realm_slug),
                None,
                None,
            )
            .await,
        )
        .await;
        let jwk = &jwks["keys"][0];
        assert!(jwk.get("d").is_none());
        let mut public = vec![4];
        for field in ["x", "y"] {
            public.extend(
                URL_SAFE_NO_PAD
                    .decode(jwk[field].as_str().unwrap())
                    .unwrap(),
            );
        }
        let jwt = token["access_token"].as_str().unwrap();
        let (message, signature) = jwt.rsplit_once('.').unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &public)
            .verify(
                message.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .unwrap();
        kms.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let fields = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token["refresh_token"].as_str().unwrap()),
            ("client_id", fixture.client_id.as_str()),
        ];
        let denied = send_form(&fixture.app, &endpoint, &fields, None).await;
        assert!(!denied.status().is_success());
        let failure: Value = decode(denied).await;
        assert_eq!(failure["error"], "server_error");
        kms.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            send_form(&fixture.app, &endpoint, &fields, None)
                .await
                .status(),
            StatusCode::OK,
            "failed signing must not consume refresh authority"
        );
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
        assert_eq!(claims["scope"], "api:read");
        assert!(claims.get("permissions").is_none());
        assert!(claims.get("roles").is_none());
        assert_eq!(claims["authz_model"], AUTHORIZATION_MODEL);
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
    async fn dpop_required_by_client_rejects_authorization_code_exchange_without_proof(
        pool: PgPool,
    ) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query("UPDATE oauth_clients SET require_dpop=TRUE WHERE id=$1")
            .bind(&fixture.client_id)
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

        let without_proof = send_form(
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
        assert_eq!(without_proof.status(), StatusCode::BAD_REQUEST);
        let body: Value = decode(without_proof).await;
        assert_eq!(body["error"], "invalid_request");

        let no_tokens_issued: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(no_tokens_issued, 0);

        let htu = format!(
            "{}/oauth/token",
            fixture
                .state
                .security()
                .realm_issuer(&fixture.realm_slug)
                .trim_end_matches('/')
        );
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", fixture.redirect_uri.as_str()),
            ("code_verifier", VERIFIER),
            ("client_id", fixture.client_id.as_str()),
        ]);
        let with_proof = fixture
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/realms/{}/oauth/token", fixture.realm_slug))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("dpop", dpop_proof(&htu))
                    .body(Body::from(serializer.finish()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(with_proof.status(), StatusCode::OK);
        let with_proof: Value = decode(with_proof).await;
        let access_token = with_proof["access_token"].as_str().unwrap();
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(access_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(claims["cnf"]["jkt"].is_string());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn dpop_required_by_resource_rejects_refresh_without_proof(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query("UPDATE resource_servers SET require_dpop=TRUE WHERE id='res_oauth_api'")
            .execute(&pool)
            .await
            .unwrap();

        let htu = format!(
            "{}/oauth/token",
            fixture
                .state
                .security()
                .realm_issuer(&fixture.realm_slug)
                .trim_end_matches('/')
        );

        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(&fixture, &handle).await;

        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", fixture.redirect_uri.as_str()),
            ("code_verifier", VERIFIER),
            ("client_id", fixture.client_id.as_str()),
        ]);
        let issued = fixture
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/realms/{}/oauth/token", fixture.realm_slug))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("dpop", dpop_proof(&htu))
                    .body(Body::from(serializer.finish()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(issued.status(), StatusCode::OK);
        let issued: Value = decode(issued).await;
        let refresh_token = issued["refresh_token"].as_str().unwrap().to_owned();

        let without_proof = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh_token),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(without_proof.status(), StatusCode::BAD_REQUEST);
        let body: Value = decode(without_proof).await;
        assert_eq!(body["error"], "invalid_request");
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
        sqlx::query("UPDATE realms SET scope_authorization_model='pending' WHERE id=$1")
            .bind(&fixture.realm_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !crate::discovery::protocol_issuance_ready(&pool, &fixture.realm_id)
                .await
                .unwrap()
        );
        let blocked = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(&fixture, &fixture.redirect_uri, "api:read", "S256"),
            None,
            None,
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        sqlx::query("UPDATE realms SET scope_authorization_model='active' WHERE id=$1")
            .bind(&fixture.realm_id)
            .execute(&pool)
            .await
            .unwrap();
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
        assert!(before["revocation_endpoint"].is_null());
        assert!(before["introspection_endpoint"].is_null());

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
            "https://oauth.example.test/realms/oauth-realm/oauth/authorize"
        );
        assert_eq!(
            ready["token_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oauth/token"
        );
        assert_eq!(ready["response_types_supported"], json!(["code"]));
        assert_eq!(
            ready["grant_types_supported"],
            json!(["authorization_code", "refresh_token", "client_credentials"])
        );
        assert_eq!(ready["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            ready["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );
        assert_eq!(ready["response_modes_supported"], json!(["query"]));
        assert_eq!(
            ready["scopes_supported"],
            json!(["api:read", "api:write", "email", "openid", "profile"]),
            "scopes_supported lists every scope defined by an active resource server"
        );
        assert_eq!(
            ready["revocation_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oauth/revoke"
        );
        assert_eq!(
            ready["introspection_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oauth/introspect"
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

    /// A legally configured auth-code-only Client (`authorization_code` + mandatory PKCE, no
    /// `refresh_token`) must not disqualify an otherwise-ready Realm's readiness — that
    /// combination is one `domain.rs::validate_client_protocol` explicitly accepts.
    #[sqlx::test(migrations = "./migrations")]
    async fn an_auth_code_only_client_does_not_disqualify_realm_readiness(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query(
            "UPDATE identity_plane_migration_gate SET phase='cutover', updated_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients(
                id, realm_id, name, client_type, token_endpoint_auth_method,
                grant_types, require_pkce
             ) VALUES('cli_auth_code_only',$1,'Auth-code only','public','none',
                      ARRAY['authorization_code'],TRUE)",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();

        let uri = format!(
            "/.well-known/oauth-authorization-server/realms/{}",
            fixture.realm_slug
        );
        let ready: Value =
            decode(send_json(&fixture.app, Method::GET, &uri, None, None).await).await;
        assert!(
            !ready["authorization_endpoint"].is_null(),
            "an auth-code-only client without refresh_token must not take the realm's readiness down"
        );
    }

    /// A genuinely invalid stored Client state — one `validate_client_protocol` would never let
    /// be written, but the readiness predicate must still catch defensively — disqualifies the
    /// realm.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_client_with_invalid_stored_type_auth_method_pairing_disqualifies_readiness(
        pool: PgPool,
    ) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query(
            "UPDATE identity_plane_migration_gate SET phase='cutover', updated_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients(
                id, realm_id, name, client_type, token_endpoint_auth_method,
                grant_types, require_pkce
             ) VALUES('cli_invalid_pairing',$1,'Invalid pairing','confidential','none',
                      ARRAY['authorization_code'],TRUE)",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();

        let uri = format!(
            "/.well-known/oauth-authorization-server/realms/{}",
            fixture.realm_slug
        );
        let disqualified: Value =
            decode(send_json(&fixture.app, Method::GET, &uri, None, None).await).await;
        assert!(
            disqualified["authorization_endpoint"].is_null(),
            "a client whose stored client_type/auth_method pairing is invalid must still disqualify readiness"
        );
    }

    /// An OIDC-ready realm publishes a real discovery document
    /// (`openid-connect-discovery`: "Discover an OIDC-ready realm").
    #[sqlx::test(migrations = "./migrations")]
    async fn openid_configuration_is_served_once_the_realm_is_oidc_ready(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let response = send_json(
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
        assert_eq!(response.status(), StatusCode::OK);
        let document: Value = decode(response).await;
        assert_eq!(
            document["issuer"],
            "https://oauth.example.test/realms/oauth-realm"
        );
        assert_eq!(
            document["jwks_uri"],
            "https://oauth.example.test/realms/oauth-realm/jwks.json"
        );
        assert_eq!(
            document["authorization_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oauth/authorize"
        );
        assert_eq!(
            document["token_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oauth/token"
        );
        assert_eq!(
            document["userinfo_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oidc/userinfo"
        );
        assert_eq!(
            document["scopes_supported"],
            json!(["api:read", "api:write", "email", "openid", "profile"])
        );
        assert_eq!(document["subject_types_supported"], json!(["public"]));
        assert_eq!(
            document["id_token_signing_alg_values_supported"],
            json!(["ES256"])
        );
        assert_eq!(
            document["end_session_endpoint"],
            "https://oauth.example.test/realms/oauth-realm/oidc/logout"
        );
    }

    /// A realm's scope catalog changing must be visible in the next metadata request: both the
    /// advertised list and its cache validator, so a client caching by etag does not miss the
    /// change (`authorization-server-discovery`: "A realm's scope catalog changes").
    #[sqlx::test(migrations = "./migrations")]
    async fn a_realms_scope_catalog_change_updates_scopes_supported_and_the_etag(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let uri = format!(
            "/.well-known/oauth-authorization-server/realms/{}",
            fixture.realm_slug
        );

        let before = send_json(&fixture.app, Method::GET, &uri, None, None).await;
        let before_etag = before
            .headers()
            .get(header::ETAG)
            .expect("etag")
            .to_str()
            .unwrap()
            .to_owned();
        let before: Value = decode(before).await;
        assert_eq!(
            before["scopes_supported"],
            json!(["api:read", "api:write", "email", "openid", "profile"])
        );

        sqlx::query(
            "INSERT INTO scopes(id,realm_id,resource_server_id,name,description)
             VALUES('scp_oauth_delete',$1,'res_oauth_api','delete','api:delete')",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();

        let after = send_json(&fixture.app, Method::GET, &uri, None, None).await;
        let after_etag = after
            .headers()
            .get(header::ETAG)
            .expect("etag")
            .to_str()
            .unwrap()
            .to_owned();
        let after: Value = decode(after).await;
        assert_eq!(
            after["scopes_supported"],
            json!([
                "api:delete",
                "api:read",
                "api:write",
                "email",
                "openid",
                "profile"
            ])
        );
        assert_ne!(
            before_etag, after_etag,
            "a changed scope catalog must invalidate any cached metadata"
        );
    }

    /// Revoking a refresh token kills its whole rotation family, not just the presented
    /// generation - a rotated-away ancestor and a freshly rotated descendant are equally dead
    /// (`oauth-token-revocation`: "Client revokes its own refresh token").
    #[sqlx::test(migrations = "./migrations")]
    async fn revoking_a_refresh_token_invalidates_its_entire_rotation_family(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let first = acquire_refresh_token(&fixture).await;

        let rotated = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &first),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(rotated.status(), StatusCode::OK);
        let rotated: Value = decode(rotated).await;
        let second = rotated["refresh_token"].as_str().unwrap().to_owned();

        let revoked = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[("token", &second), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);

        let descendant_use = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &second),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(
            descendant_use.status(),
            StatusCode::BAD_REQUEST,
            "the presented generation must reject use after revocation"
        );

        let revoked_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            revoked_count, 2,
            "revocation must reach every generation in the family, not only the presented one"
        );
    }

    /// RFC 7009 §2.2: revocation must not signal token validity. An unknown token, an
    /// already-revoked token, and a token owned by a different Client all return the identical
    /// success response, and only the last of these must leave the victim's token untouched.
    #[sqlx::test(migrations = "./migrations")]
    async fn revocation_never_signals_token_validity_or_ownership(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;

        let unknown = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[
                ("token", "rtk_unknown.garbage"),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::OK);

        let token = acquire_refresh_token(&fixture).await;
        let first_revoke = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[("token", &token), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(first_revoke.status(), StatusCode::OK);
        let second_revoke = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[("token", &token), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(
            second_revoke.status(),
            unknown.status(),
            "revoking an already-revoked token must look identical to revoking an unknown one"
        );

        // A different, authenticated Client submitting someone else's token must not revoke it.
        sqlx::query(
            "INSERT INTO oauth_clients(
                id, realm_id, name, client_type, token_endpoint_auth_method,
                grant_types, require_pkce
             ) VALUES('cli_oauth_other',$1,'Other client','public','none',
                      ARRAY['authorization_code','refresh_token'],TRUE)",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        let victim_token = acquire_refresh_token(&fixture).await;
        let cross_client_revoke = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[("token", &victim_token), ("client_id", "cli_oauth_other")],
            None,
        )
        .await;
        assert_eq!(
            cross_client_revoke.status(),
            StatusCode::OK,
            "the response must not reveal that the token belongs to someone else"
        );

        let still_usable = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &victim_token),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(
            still_usable.status(),
            StatusCode::OK,
            "a Client cannot revoke a token it does not own"
        );
    }

    fn decode_jwt_claims(token: &str) -> Value {
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }

    /// An authorization-code grant that requests `openid` gets an ID token identifying the Realm
    /// User, the Client as audience, and the authentication time
    /// (`openid-connect-discovery`: "Authorization-code grant requests the openid scope").
    #[sqlx::test(migrations = "./migrations")]
    async fn authorization_code_grant_requesting_openid_includes_an_id_token(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let response = acquire_token_response_with_scope(&fixture, "openid api:read").await;
        let id_token = response["id_token"].as_str().expect("id_token present");
        let claims = decode_jwt_claims(id_token);

        assert_eq!(
            claims["iss"],
            "https://oauth.example.test/realms/oauth-realm"
        );
        assert_eq!(claims["sub"], fixture.realm_user_id);
        assert_eq!(claims["aud"], fixture.client_id);
        assert!(claims["exp"].as_i64().unwrap() > claims["iat"].as_i64().unwrap());
        assert!(claims["auth_time"].as_i64().unwrap() <= claims["iat"].as_i64().unwrap());
    }

    /// A grant that never requested `openid` gets no ID token at all
    /// (`openid-connect-discovery`: "Grant does not request the openid scope").
    #[sqlx::test(migrations = "./migrations")]
    async fn a_grant_without_the_openid_scope_has_no_id_token(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let response = acquire_token_response_with_scope(&fixture, "api:read").await;
        assert!(
            response.get("id_token").is_none(),
            "id_token must be entirely absent, not merely null, when openid was not requested"
        );
    }

    /// A refresh grant renewing an `openid` session reissues a fresh ID token whose `auth_time`
    /// still reflects the *original* authentication, not the refresh
    /// (`openid-connect-discovery`: "Refresh grant renews an OIDC session").
    #[sqlx::test(migrations = "./migrations")]
    async fn a_refresh_grant_renews_the_id_token_but_keeps_the_original_auth_time(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let first = acquire_token_response_with_scope(&fixture, "openid api:read").await;
        let first_id_claims = decode_jwt_claims(first["id_token"].as_str().unwrap());
        let first_refresh = first["refresh_token"].as_str().unwrap();

        // A session's `authenticated_at` only has second precision, so a refresh issued in the
        // same instant as login would trivially match even if auth_time were wrongly re-derived
        // from "now". Back-dating the session proves the ID token actually carries the original
        // moment forward rather than recomputing it at refresh time.
        sqlx::query(
            "UPDATE realm_user_sessions SET authenticated_at = authenticated_at - INTERVAL '1 hour'
             WHERE realm_id=$1",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();

        let rotated = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", first_refresh),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(rotated.status(), StatusCode::OK);
        let rotated: Value = decode(rotated).await;
        let second_id_claims = decode_jwt_claims(rotated["id_token"].as_str().expect("id_token"));

        assert_ne!(
            first["id_token"].as_str().unwrap(),
            rotated["id_token"].as_str().unwrap(),
            "the refreshed ID token must be freshly issued, not the original token replayed"
        );
        assert_eq!(
            second_id_claims["auth_time"],
            first_id_claims["auth_time"].as_i64().unwrap() - 3600,
            "auth_time must track the original authentication moment, not the refresh"
        );
    }

    async fn get_bearer(fixture: &Fixture, realm_slug: &str, token: &str) -> Response<Body> {
        fixture
            .app
            .clone()
            .oneshot(
                Request::get(format!("/realms/{realm_slug}/oidc/userinfo"))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// A valid bearer token carrying `openid` gets `sub` plus whatever its other granted scopes
    /// permit (`openid-connect-discovery`: "Valid bearer token requests claims").
    #[sqlx::test(migrations = "./migrations")]
    async fn userinfo_returns_claims_permitted_by_the_tokens_granted_scopes(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let response =
            acquire_token_response_with_scope(&fixture, "openid profile email api:read").await;
        let access_token = response["access_token"].as_str().unwrap();

        let userinfo = get_bearer(&fixture, &fixture.realm_slug, access_token).await;
        assert_eq!(userinfo.status(), StatusCode::OK);
        let userinfo: Value = decode(userinfo).await;
        assert_eq!(userinfo["sub"], fixture.realm_user_id);
        assert_eq!(userinfo["name"], "Ada");
        assert_eq!(userinfo["email"], "ada@example.test");
        assert_eq!(userinfo["email_verified"], true);
    }

    /// A token without `openid` — even one with other granted scopes — must not return claims
    /// (`openid-connect-discovery`: "Token lacks the openid scope").
    #[sqlx::test(migrations = "./migrations")]
    async fn userinfo_rejects_a_token_without_the_openid_scope(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (access_token, _refresh_token) = acquire_tokens(&fixture).await;

        let response = get_bearer(&fixture, &fixture.realm_slug, &access_token).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            body.is_empty(),
            "a scope-insufficient response must carry no claims"
        );
    }

    /// A missing, expired, or malformed bearer token gets an unauthorized response with a
    /// `WWW-Authenticate` challenge and no claims
    /// (`openid-connect-discovery`: "Token is missing, expired, or invalid").
    #[sqlx::test(migrations = "./migrations")]
    async fn userinfo_rejects_missing_expired_and_invalid_tokens(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;

        let no_header = fixture
            .app
            .clone()
            .oneshot(
                Request::get(format!("/realms/{}/oidc/userinfo", fixture.realm_slug))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_header.status(), StatusCode::UNAUTHORIZED);
        assert!(no_header.headers().get(header::WWW_AUTHENTICATE).is_some());

        let garbage = get_bearer(&fixture, &fixture.realm_slug, "not-a-real-token").await;
        assert_eq!(garbage.status(), StatusCode::UNAUTHORIZED);
        assert!(garbage.headers().get(header::WWW_AUTHENTICATE).is_some());

        let now = fixture.state.now().timestamp();
        let expired = sign_test_token(
            &fixture,
            json!({
                "iss": "https://oauth.example.test/realms/oauth-realm",
                "sub": fixture.realm_user_id,
                "realm_id": fixture.realm_id,
                "aud": [fixture.client_id.clone()],
                "client_id": fixture.client_id,
                "exp": now - 1,
                "iat": now - 3_600,
                "jti": "jti_userinfo_expired_test",
                "scope": "openid api:read",
                "roles": Vec::<String>::new(),
                "authz_model": AUTHORIZATION_MODEL,
                "family_id": "rtf_userinfo_expired_test",
            }),
        )
        .await;
        let expired_response = get_bearer(&fixture, &fixture.realm_slug, &expired).await;
        assert_eq!(expired_response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            expired_response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .is_some()
        );
    }

    /// A valid `id_token_hint` terminates the session and its refresh-token family
    /// (`oidc-session-management`: "Logout with a valid id_token_hint").
    #[sqlx::test(migrations = "./migrations")]
    async fn logout_with_a_valid_id_token_hint_terminates_the_session_and_its_family(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let response = acquire_token_response_with_scope(&fixture, "openid api:read").await;
        let id_token = response["id_token"].as_str().unwrap();
        let refresh_token = response["refresh_token"].as_str().unwrap().to_owned();

        let logout = send_form(
            &fixture.app,
            &format!("/realms/{}/oidc/logout", fixture.realm_slug),
            &[("id_token_hint", id_token)],
            None,
        )
        .await;
        assert_eq!(logout.status(), StatusCode::OK);

        let live_sessions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_sessions
             WHERE realm_id=$1 AND realm_user_id=$2 AND revoked_at IS NULL",
        )
        .bind(&fixture.realm_id)
        .bind(&fixture.realm_user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live_sessions, 0, "logout must terminate the session");

        let refresh_attempt = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh_token),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(
            refresh_attempt.status(),
            StatusCode::BAD_REQUEST,
            "logout must revoke the refresh-token family too"
        );
    }

    /// A logout request whose `id_token_hint` matches no active session completes exactly like a
    /// successful one - no error, no indication whether a session existed
    /// (`oidc-session-management`: "Logout without a matching session").
    #[sqlx::test(migrations = "./migrations")]
    async fn logout_without_a_matching_session_completes_without_error(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let now = fixture.state.now().timestamp();
        let hint_for_nobody = sign_test_token(
            &fixture,
            json!({
                "iss": "https://oauth.example.test/realms/oauth-realm",
                "sub": "rusr_nonexistent",
                "aud": fixture.client_id,
                "exp": now + 3_600,
                "iat": now,
                "auth_time": now,
            }),
        )
        .await;

        let logout = send_form(
            &fixture.app,
            &format!("/realms/{}/oidc/logout", fixture.realm_slug),
            &[("id_token_hint", hint_for_nobody.as_str())],
            None,
        )
        .await;
        assert_eq!(logout.status(), StatusCode::OK);

        // A missing hint entirely, and a garbage one, must complete exactly the same way.
        let no_hint = send_form(
            &fixture.app,
            &format!("/realms/{}/oidc/logout", fixture.realm_slug),
            &[],
            None,
        )
        .await;
        assert_eq!(no_hint.status(), logout.status());

        let garbage_hint = send_form(
            &fixture.app,
            &format!("/realms/{}/oidc/logout", fixture.realm_slug),
            &[("id_token_hint", "not-a-real-token")],
            None,
        )
        .await;
        assert_eq!(garbage_hint.status(), logout.status());
    }

    /// A logout naming a registered `post_logout_redirect_uri` redirects there; one naming an
    /// unregistered URI still terminates the session but does not redirect to it
    /// (`oidc-session-management`: "Registered post-logout redirect", "Unregistered post-logout
    /// redirect").
    #[sqlx::test(migrations = "./migrations")]
    async fn logout_redirects_only_to_a_registered_post_logout_uri(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let response = acquire_token_response_with_scope(&fixture, "openid api:read").await;
        let id_token = response["id_token"].as_str().unwrap();

        let unregistered = send_form(
            &fixture.app,
            &format!("/realms/{}/oidc/logout", fixture.realm_slug),
            &[
                ("id_token_hint", id_token),
                (
                    "post_logout_redirect_uri",
                    "https://evil.example/after-logout",
                ),
            ],
            None,
        )
        .await;
        assert_eq!(
            unregistered.status(),
            StatusCode::OK,
            "an unregistered redirect URI must not be followed"
        );
        let live_sessions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_sessions
             WHERE realm_id=$1 AND realm_user_id=$2 AND revoked_at IS NULL",
        )
        .bind(&fixture.realm_id)
        .bind(&fixture.realm_user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            live_sessions, 0,
            "the session is still terminated even without a redirect"
        );

        let second = acquire_token_response_with_scope(&fixture, "openid api:read").await;
        let second_id_token = second["id_token"].as_str().unwrap();
        let registered = send_form(
            &fixture.app,
            &format!("/realms/{}/oidc/logout", fixture.realm_slug),
            &[
                ("id_token_hint", second_id_token),
                ("post_logout_redirect_uri", fixture.redirect_uri.as_str()),
                ("state", "post-logout-state"),
            ],
            None,
        )
        .await;
        assert_eq!(registered.status(), StatusCode::FOUND);
        let location = registered
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(location.starts_with(&fixture.redirect_uri));
        assert!(location.contains("state=post-logout-state"));
    }

    /// A live access token introspects as active with its real claims
    /// (`oauth-token-introspection`: "Introspect a live access token").
    #[sqlx::test(migrations = "./migrations")]
    async fn introspecting_a_live_access_token_returns_its_claims(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (access_token, _refresh_token) = acquire_tokens(&fixture).await;

        let response = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[
                ("token", access_token.as_str()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response: Value = decode(response).await;
        assert_eq!(response["active"], true);
        assert_eq!(response["client_id"], fixture.client_id);
        assert_eq!(response["sub"], fixture.realm_user_id);
        assert_eq!(response["scope"], "api:read");
        assert!(response["exp"].as_i64().is_some());
        assert!(response["iat"].as_i64().is_some());
    }

    /// An expired token introspects as inactive with no other claims present
    /// (`oauth-token-introspection`: "Introspect an expired or revoked token").
    #[sqlx::test(migrations = "./migrations")]
    async fn introspecting_an_expired_token_returns_inactive(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let now = fixture.state.now().timestamp();
        let expired = sign_test_token(
            &fixture,
            json!({
                "iss": "https://oauth.example.test/realms/oauth-realm",
                "sub": fixture.realm_user_id,
                "realm_id": fixture.realm_id,
                "aud": [fixture.client_id.clone()],
                "client_id": fixture.client_id,
                "exp": now - 1,
                "iat": now - 3_600,
                "jti": "jti_expired_test",
                "scope": "api:read",
                "roles": Vec::<String>::new(),
                "authz_model": AUTHORIZATION_MODEL,
                "family_id": "rtf_expired_test",
            }),
        )
        .await;

        let response = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[
                ("token", expired.as_str()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response: Value = decode(response).await;
        assert_eq!(response["active"], false);
        assert_eq!(
            response.as_object().unwrap().len(),
            1,
            "an inactive token must reveal nothing beyond active:false"
        );
    }

    /// A token whose refresh-token family was revoked introspects as inactive even though its own
    /// `exp` has not passed — the real-time revocation visibility design.md calls out as the
    /// reason introspection exists at all.
    #[sqlx::test(migrations = "./migrations")]
    async fn introspecting_a_token_whose_family_was_revoked_returns_inactive(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (access_token, refresh_token) = acquire_tokens(&fixture).await;

        let revoked = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/revoke", fixture.realm_slug),
            &[
                ("token", refresh_token.as_str()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);

        let response = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[
                ("token", access_token.as_str()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        let response: Value = decode(response).await;
        assert_eq!(
            response["active"], false,
            "the access token must reflect its family's revocation, not just the JWT's own exp"
        );
    }

    /// A token that verifies against no key this realm recognizes — the same situation as a token
    /// issued by a different realm, which signs under a key this realm's lookup never returns —
    /// introspects as inactive rather than revealing any detail (`oauth-token-introspection`:
    /// "Caller from a different realm").
    #[sqlx::test(migrations = "./migrations")]
    async fn introspecting_a_token_from_an_unrecognized_key_returns_inactive(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let now = fixture.state.now().timestamp();
        use crate::signing::KeyBackend;
        let foreign_backend = crate::signing::LocalDevelopmentKeyBackend::new(
            crate::config::SecretKey::for_tests(77),
        );
        let foreign_key = foreign_backend
            .generate_es256("foreign-kid", &[])
            .await
            .unwrap();
        let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": "foreign-kid" });
        let claims = json!({
            "iss": "https://other-realm.example.test",
            "sub": fixture.realm_user_id,
            "realm_id": "rlm_other",
            "aud": [fixture.client_id.clone()],
            "client_id": fixture.client_id,
            "exp": now + 3_600,
            "iat": now,
            "jti": "jti_foreign_test",
            "scope": "api:read",
            "roles": Vec::<String>::new(),
            "authz_model": AUTHORIZATION_MODEL,
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let signature = foreign_backend
            .sign_es256(
                &foreign_key.backend_ref,
                &foreign_key.encrypted_private_key,
                &foreign_key.encryption_nonce,
                signing_input.as_bytes(),
            )
            .await
            .unwrap();
        let foreign_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

        let response = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[
                ("token", foreign_token.as_str()),
                ("client_id", &fixture.client_id),
            ],
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response: Value = decode(response).await;
        assert_eq!(response["active"], false);
    }

    /// Authentication happens before the token is evaluated at all: an unauthenticated caller is
    /// rejected outright, not answered with `active: false`
    /// (`oauth-token-introspection`: "Unauthenticated introspection request").
    #[sqlx::test(migrations = "./migrations")]
    async fn an_unauthenticated_introspection_request_is_rejected(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (access_token, _refresh_token) = acquire_tokens(&fixture).await;

        let response = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", access_token.as_str())],
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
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
    #[sqlx::test(migrations = "./migrations")]
    async fn role_entitlements_bound_consent_but_not_oidc_scopes(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query("DELETE FROM realm_role_scope_mappings WHERE realm_id=$1")
            .bind(&fixture.realm_id)
            .execute(&pool)
            .await
            .unwrap();
        let (_, handle) = start_authorization(&fixture).await;
        let denied = login_interaction(&fixture, &handle, "ada@example.test", PASSWORD).await;
        assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            decode::<Value>(denied).await["error"]["code"],
            "invalid_scope"
        );
        let identity = acquire_token_response_with_scope(&fixture, "openid profile email").await;
        assert_eq!(identity["scope"], "openid profile email");
        assert!(identity["id_token"].is_string());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn consent_and_refresh_recheck_current_scope_authority(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        sqlx::query(
            "DELETE FROM realm_role_scope_mappings WHERE realm_id=$1 AND scope_id='scp_oauth_read'",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        let denied = send_json(
            &fixture.app,
            Method::POST,
            &format!("/oauth/interaction/{handle}/consent"),
            None,
            Some(json!({"approve":true})),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
        sqlx::query("INSERT INTO realm_role_scope_mappings(realm_id,realm_role_id,scope_id) VALUES($1,'rrol_oauth_reader','scp_oauth_read')").bind(&fixture.realm_id).execute(&pool).await.unwrap();
        let refresh = acquire_refresh_token(&fixture).await;
        sqlx::query(
            "DELETE FROM client_scope_mappings WHERE realm_id=$1 AND scope_id='scp_oauth_read'",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        let denied = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &fixture.client_id),
                ("refresh_token", &refresh),
            ],
            None,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
        assert_eq!(decode::<Value>(denied).await["error"], "invalid_grant");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn refresh_scope_narrowing_cannot_recover_removed_authority(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query("INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id) VALUES('csm_extra_write',$1,$2,'scp_oauth_write')").bind(&fixture.realm_id).bind(&fixture.client_id).execute(&pool).await.unwrap();
        let first = acquire_token_response_with_scope(&fixture, "api:read api:write").await;
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let narrowed = send_form(
            &fixture.app,
            &endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &fixture.client_id),
                ("refresh_token", first["refresh_token"].as_str().unwrap()),
                ("scope", "api:read"),
            ],
            None,
        )
        .await;
        assert_eq!(narrowed.status(), StatusCode::OK);
        let narrowed: Value = decode::<Value>(narrowed).await;
        assert_eq!(narrowed["scope"], "api:read");
        let expanded = send_form(
            &fixture.app,
            &endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &fixture.client_id),
                ("refresh_token", narrowed["refresh_token"].as_str().unwrap()),
                ("scope", "api:write"),
            ],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(expanded).await["error"], "invalid_scope");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn same_local_scope_name_never_adds_another_resource_audience(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        sqlx::query("INSERT INTO resource_servers(id,realm_id,name,audience,slug) VALUES('res_reports',$1,'Reports','https://reports.example.test','reports')").bind(&fixture.realm_id).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES('scp_reports_read',$1,'res_reports','read','Read reports')").bind(&fixture.realm_id).execute(&pool).await.unwrap();
        let first = acquire_token_response_with_scope(&fixture, "api:read").await;
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    first["access_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["aud"], json!(["https://api.example.test"]));
        let request = send_json(
            &fixture.app,
            Method::GET,
            &authorization_uri(&fixture, &fixture.redirect_uri, "reports:read", "S256"),
            None,
            None,
        )
        .await;
        assert!(
            request.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .contains("invalid_scope")
        );
        let (_, refresh) = acquire_tokens(&fixture).await;
        sqlx::query("UPDATE resource_servers SET audience='https://changed.example.test' WHERE id='res_oauth_api'").execute(&pool).await.unwrap();
        let denied = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &fixture.client_id),
                ("refresh_token", &refresh),
            ],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(denied).await["error"], "invalid_grant");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn scope_revocation_serializes_with_refresh_and_legacy_tokens_are_inactive(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let refresh = acquire_refresh_token(&fixture).await;
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(&fixture.realm_id)
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query(
            "DELETE FROM realm_role_scope_mappings WHERE realm_id=$1 AND scope_id='scp_oauth_read'",
        )
        .bind(&fixture.realm_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
        let app = fixture.app.clone();
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let client = fixture.client_id.clone();
        let waiting = tokio::spawn(async move {
            send_form(
                &app,
                &endpoint,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &client),
                    ("refresh_token", &refresh),
                ],
                None,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        transaction.commit().await.unwrap();
        assert_eq!(
            decode::<Value>(waiting.await.unwrap()).await["error"],
            "invalid_grant"
        );
        let legacy=sign_test_token(&fixture,json!({"iss":format!("https://oauth.example.test/realms/{}",fixture.realm_slug),"sub":fixture.realm_user_id,"aud":["https://api.example.test"],"exp":chrono::Utc::now().timestamp()+300,"iat":chrono::Utc::now().timestamp(),"scope":"api:read"})).await;
        let inspected = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", &legacy), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(inspected).await, json!({"active":false}));
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn user_disable_serializes_with_refresh_and_invalidates_online_tokens(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let tokens = acquire_token_response_with_scope(&fixture, "openid api:read").await;
        let access = tokens["access_token"].as_str().unwrap().to_owned();
        let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(&fixture.realm_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE realm_users SET status='disabled',disabled_at=NOW(),security_revision=security_revision+1 WHERE realm_id=$1 AND id=$2")
            .bind(&fixture.realm_id).bind(&fixture.realm_user_id).execute(&mut *tx).await.unwrap();
        let app = fixture.app.clone();
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let client = fixture.client_id.clone();
        let waiting = tokio::spawn(async move {
            send_form(
                &app,
                &endpoint,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &client),
                    ("refresh_token", &refresh),
                ],
                None,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        tx.commit().await.unwrap();
        assert_eq!(
            decode::<Value>(waiting.await.unwrap()).await["error"],
            "invalid_grant"
        );
        let inspected = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", &access), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(inspected).await, json!({"active":false}));
        let response = fixture
            .app
            .clone()
            .oneshot(
                Request::get(format!("/realms/{}/oidc/userinfo", fixture.realm_slug))
                    .header(header::AUTHORIZATION, format!("Bearer {access}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM refresh_families WHERE realm_id=$1 AND status='active'"
            )
            .bind(&fixture.realm_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
            0
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn session_revocation_serializes_with_refresh(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let refresh = acquire_refresh_token(&fixture).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(&fixture.realm_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE realm_user_sessions SET revoked_at=NOW(),revocation_reason='logout' WHERE realm_id=$1").bind(&fixture.realm_id).execute(&mut *tx).await.unwrap();
        let app = fixture.app.clone();
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let client = fixture.client_id.clone();
        let waiting = tokio::spawn(async move {
            send_form(
                &app,
                &endpoint,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &client),
                    ("refresh_token", &refresh),
                ],
                None,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        tx.commit().await.unwrap();
        assert_eq!(
            decode::<Value>(waiting.await.unwrap()).await["error"],
            "invalid_grant"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM refresh_tokens WHERE realm_id=$1")
                .bind(&fixture.realm_id)
                .fetch_one(&pool)
                .await
                .unwrap(),
            1,
            "no replacement generation may be issued after revocation commits"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn session_expiry_immediately_invalidates_online_tokens_and_refresh(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (access, refresh) = acquire_tokens(&fixture).await;
        sqlx::query(
            "UPDATE realm_user_sessions SET expires_at=NOW()-INTERVAL '1 second' WHERE realm_id=$1",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        let inspected = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/introspect", fixture.realm_slug),
            &[("token", &access), ("client_id", &fixture.client_id)],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(inspected).await, json!({"active":false}));
        let response = send_form(
            &fixture.app,
            &format!("/realms/{}/oauth/token", fixture.realm_slug),
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &fixture.client_id),
                ("refresh_token", &refresh),
            ],
            None,
        )
        .await;
        assert_eq!(decode::<Value>(response).await["error"], "invalid_grant");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn code_exchange_rejects_revoked_and_recreated_scope_identity(pool: PgPool) {
        let fixture = create_fixture(pool.clone(), true).await;
        let (_, handle) = start_authorization(&fixture).await;
        assert_eq!(
            login_interaction(&fixture, &handle, "ada@example.test", PASSWORD)
                .await
                .status(),
            StatusCode::OK
        );
        let code = approve(&fixture, &handle).await;
        sqlx::query(
            "DELETE FROM realm_role_scope_mappings WHERE realm_id=$1 AND scope_id='scp_oauth_read'",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        let endpoint = format!("/realms/{}/oauth/token", fixture.realm_slug);
        let fields = [
            ("grant_type", "authorization_code"),
            ("client_id", fixture.client_id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", fixture.redirect_uri.as_str()),
            ("code_verifier", VERIFIER),
        ];
        let denied = send_form(&fixture.app, &endpoint, &fields, None).await;
        assert_eq!(decode::<Value>(denied).await["error"], "invalid_grant");
        sqlx::query(
            "DELETE FROM client_scope_mappings WHERE realm_id=$1 AND scope_id='scp_oauth_read'",
        )
        .bind(&fixture.realm_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM scopes WHERE realm_id=$1 AND id='scp_oauth_read'")
            .bind(&fixture.realm_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES('scp_recreated',$1,'res_oauth_api','read','Read recreated')").bind(&fixture.realm_id).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id) VALUES('csm_recreated',$1,$2,'scp_recreated')").bind(&fixture.realm_id).bind(&fixture.client_id).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO realm_role_scope_mappings(realm_id,realm_role_id,scope_id) VALUES($1,'rrol_oauth_reader','scp_recreated')").bind(&fixture.realm_id).execute(&pool).await.unwrap();
        let denied = send_form(&fixture.app, &endpoint, &fields, None).await;
        assert_eq!(decode::<Value>(denied).await["error"], "invalid_grant");
    }
}
