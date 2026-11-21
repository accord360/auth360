//! External browser flow boundary with independent HttpOnly state binding and explicit linking.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{
        ApiError, Completed, ExpectedRevision, PageQuery, SafeJson, SafePath as Path,
        SafeQuery as Query,
    },
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::{delete, get, post},
};
use customer_identity_application::{
    enrollment::enroll_password as hash_password,
    federation::{ExternalCallback, ExternalIdentity},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
/// No redirect or account selector can be supplied by the initiating browser.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalStart {
    /// Omitted or api preserves direct API completion; hosted_ui selects the configured UI.
    pub callback_mode: Option<CallbackMode>,
}
/// Closed callback selection; arbitrary redirect URLs are not accepted.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CallbackMode {
    /// Direct API callback, compatible with existing clients.
    Api,
    /// Server-consumed callback at the configured UI origin.
    HostedUi,
}
/// Upstream redirect only; browser proof is exclusively an HttpOnly cookie.
#[derive(Serialize, ToSchema)]
pub struct ExternalRedirect {
    /// Exact configured provider endpoint with server-created transaction parameters.
    pub authorization_url: String,
}
/// Standard code callback; no caller-supplied issuer or local identity is accepted.
#[derive(Deserialize, ToSchema, IntoParams)]
#[into_params(parameter_in=Query)]
#[serde(deny_unknown_fields)]
pub struct CallbackQuery {
    /// One-use state returned by the upstream provider.
    pub state: String,
    /// Upstream code for exact registered callback and PKCE verifier.
    pub code: Option<String>,
    /// Bounded upstream denial, mutually exclusive with code.
    pub error: Option<String>,
    /// Bounded provider diagnostic, never returned or logged.
    pub error_description: Option<String>,
    /// Optional provider session-state hint, ignored for identity decisions.
    pub session_state: Option<String>,
}
/// Server-consumed local session result; upstream credentials are never returned.
#[derive(Serialize, ToSchema)]
pub struct ExternalLoginResult {
    /// New local bearer for login; absent for explicit linking.
    pub access_token: Option<String>,
    /// Local lifetime when login completed.
    pub expires_in_seconds: Option<u32>,
}
/// Safe own-link metadata.
#[derive(Serialize, ToSchema)]
pub struct LinkedIdentity {
    /// Scoped link selector.
    pub id: Uuid,
    /// Scoped provider selector.
    pub provider_id: Uuid,
    /// Exact upstream issuer.
    pub issuer: String,
    /// Current link eligibility.
    pub active: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Bounded own-link list.
#[derive(Serialize, ToSchema)]
pub struct LinkedIdentityPage {
    /// Own links only.
    pub items: Vec<LinkedIdentity>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// First password enrollment requires a recently authenticated external session.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollPassword {
    /// New password satisfying normal enrollment policy.
    pub password: String,
}
/// Enforces explicit UI origin so attackers cannot plant a login/link transaction in another browser.
fn origin(state: &BusinessState, headers: &HeaderMap) -> Result<(), ApiError> {
    let expected = state
        .federation
        .as_ref()
        .and_then(|s| s.ui_origin.as_deref())
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "ui_unavailable"))?;
    if headers.get_all("origin").iter().count() != 1
        || headers.get("origin").and_then(|v| v.to_str().ok())
            != url::Url::parse(expected)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .as_deref()
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "invalid_origin"));
    }
    Ok(())
}
/// Issues an independent per-transaction cookie, scoped to the exact directory/provider callback.
async fn begin(
    state: &BusinessState,
    directory: Uuid,
    provider: Uuid,
    peer: SocketAddr,
    headers: HeaderMap,
    link: bool,
    hosted: bool,
) -> Result<Response, ApiError> {
    origin(state, &headers)?;
    crate::enrollment_http::limit(state, directory, peer, &headers, &provider.to_string()).await?;
    let session = if link { Some(bearer(&headers)?) } else { None };
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    let result = if hosted {
        store
            .start_external_hosted(
                IdentityDirectoryId::from_uuid(directory),
                IdentityId::from_uuid(provider),
                session.as_ref(),
            )
            .await?
    } else {
        store
            .start_external(
                IdentityDirectoryId::from_uuid(directory),
                IdentityId::from_uuid(provider),
                session.as_ref(),
            )
            .await?
    };
    let url = url::Url::parse(&result.authorization_url)
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let selector = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .and_then(|(_, v)| v.split_once('.').map(|(id, _)| id.to_owned()))
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let path = format!("/v1/identity-directories/{directory}/auth/external/{provider}/callback");
    let secure = if store.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "customer_external_{selector}={}; Path={path}; HttpOnly; SameSite=Lax; Max-Age=300{secure}",
        result.browser_proof
    );
    let mut response = no_store(ExternalRedirect {
        authorization_url: result.authorization_url,
    });
    response.headers_mut().insert(
        "set-cookie",
        HeaderValue::from_str(&cookie)
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
    );
    Ok(response)
}

/// Start with current directory and method evidence checks.
#[utoipa::path(post,operation_id="external_start",path="/v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/start",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path)),request_body=ExternalStart,responses((status=200,description="Completed",body=ExternalRedirect),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof or current evidence",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn start(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, provider)): Path<(Uuid, Uuid)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    SafeJson(input): SafeJson<ExternalStart>,
) -> Result<Response, ApiError> {
    begin(
        &state,
        directory,
        provider,
        peer,
        headers,
        false,
        matches!(input.callback_mode, Some(CallbackMode::HostedUi)),
    )
    .await
}

/// Link start with current directory and method evidence checks.
#[utoipa::path(post,operation_id="external_link_start",path="/v1/identity-directories/{identity_directory_id}/me/linked-identities/{provider_id}/start",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path)),request_body=ExternalStart,responses((status=200,description="Completed",body=ExternalRedirect),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof or current evidence",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn link_start(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, provider)): Path<(Uuid, Uuid)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    SafeJson(input): SafeJson<ExternalStart>,
) -> Result<Response, ApiError> {
    begin(
        &state,
        directory,
        provider,
        peer,
        headers,
        true,
        matches!(input.callback_mode, Some(CallbackMode::HostedUi)),
    )
    .await
}

/// Callback with current directory and method evidence checks.
#[utoipa::path(get,operation_id="external_callback",path="/v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/callback",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path),CallbackQuery),responses((status=200,description="Completed",body=ExternalLoginResult),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof or current evidence",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn callback(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, provider)): Path<(Uuid, Uuid)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(input): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    if input
        .session_state
        .as_ref()
        .is_some_and(|value| value.len() > 1024)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let selector = input
        .state
        .split_once('.')
        .and_then(|(id, _)| Uuid::parse_str(id).ok())
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_external_proof"))?;
    crate::enrollment_http::limit(&state, directory, peer, &headers, &selector.to_string()).await?;
    let name = format!("customer_external_{selector}");
    let mut proofs = Vec::new();
    for value in headers.get_all("cookie") {
        let value = value
            .to_str()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_cookie"))?;
        for pair in value.split(';') {
            if let Some((key, value)) = pair.trim().split_once('=')
                && key == name
            {
                proofs.push(value);
            }
        }
    }
    if proofs.len() != 1 {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_external_proof"));
    }
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    if input.code.is_some() == input.error.is_some()
        || input
            .error
            .as_ref()
            .is_some_and(|e| e.is_empty() || e.len() > 128)
        || input
            .error_description
            .as_ref()
            .is_some_and(|e| e.len() > 1024)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let callback = ExternalCallback {
        directory: IdentityDirectoryId::from_uuid(directory),
        provider: IdentityId::from_uuid(provider),
        state: &input.state,
        browser_proof: proofs[0],
        code: input.code.as_deref().unwrap_or(""),
    };
    let value = if input.error.is_some() {
        store.cancel_external(callback).await?
    } else {
        store.complete_external(callback).await?
    };
    let mut response = no_store(ExternalLoginResult {
        access_token: value.session,
        expires_in_seconds: value.expires_in_seconds,
    });
    let path = format!("/v1/identity-directories/{directory}/auth/external/{provider}/callback");
    let secure = if store.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    response.headers_mut().insert(
        "set-cookie",
        HeaderValue::from_str(&format!(
            "{name}=; Path={path}; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
        ))
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
    );
    Ok(response)
}

/// Links with current directory and method evidence checks.
#[utoipa::path(get,operation_id="external_links",path="/v1/identity-directories/{identity_directory_id}/me/linked-identities",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Completed",body=LinkedIdentityPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof or current evidence",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn links(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let session = bearer(&headers)?;
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    let (limit, after) = input.validate()?;
    let after = after
        .map(|s| Uuid::parse_str(&s).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let items: Vec<_> = store
        .linked_identities(
            IdentityDirectoryId::from_uuid(directory),
            &session,
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(|v| LinkedIdentity {
            id: *v.id.as_uuid(),
            provider_id: *v.provider.as_uuid(),
            issuer: v.issuer,
            active: v.active,
            revision: v.revision,
        })
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(LinkedIdentityPage { items, next_cursor }))
}

/// Unlink with current directory and method evidence checks.
#[utoipa::path(delete,operation_id="external_unlink",path="/v1/identity-directories/{identity_directory_id}/me/linked-identities/{link_id}",params(("identity_directory_id"=Uuid,Path),("link_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof or current evidence",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn unlink(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, link)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let session = bearer(&headers)?;
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    store
        .unlink_identity(
            IdentityDirectoryId::from_uuid(directory),
            &session,
            IdentityId::from_uuid(link),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Enroll password with current directory and method evidence checks.
#[utoipa::path(post,operation_id="external_enroll_password",path="/v1/identity-directories/{identity_directory_id}/me/password/enroll",params(("identity_directory_id"=Uuid,Path)),request_body=EnrollPassword,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof or current evidence",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn enroll_password(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    SafeJson(input): SafeJson<EnrollPassword>,
) -> Result<Response, ApiError> {
    let session = bearer(&headers)?;
    crate::enrollment_http::limit(&state, directory, peer, &headers, "password-enrollment").await?;
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    let password = hash_password(state.passwords.as_ref(), input.password).await?;
    store
        .enroll_first_password(
            IdentityDirectoryId::from_uuid(directory),
            &session,
            password,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Mounts external customer authentication, explicit linking and first-password enrollment.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/start",post(start)).route("/v1/identity-directories/{identity_directory_id}/me/linked-identities/{provider_id}/start",post(link_start)).route("/v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/callback",get(callback)).route("/v1/identity-directories/{identity_directory_id}/me/linked-identities",get(links)).route("/v1/identity-directories/{identity_directory_id}/me/linked-identities/{link_id}",delete(unlink)).route("/v1/identity-directories/{identity_directory_id}/me/password/enroll",post(enroll_password))
}
