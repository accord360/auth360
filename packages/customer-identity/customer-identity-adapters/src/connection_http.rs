//! Safe authenticated customer connection views, separate from login identities.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, PageQuery, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::{get, post},
};
use customer_identity_application::connection::{Connection, Connections};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Owned metadata only; no tokens or encrypted credentials.
#[derive(Serialize, ToSchema)]
pub struct ConnectionView {
    /// Latest confirmed interactive connection/reconnection, Unix seconds; null if unknown.
    pub last_connected_at_seconds: Option<i64>,
    /// Recorded successful provider access-token acquisitions, not a lifetime provider total.
    pub provider_tokens_obtained: u64,
    /// Recorded successful application deliveries; repeated deliveries may reuse one token.
    pub access_deliveries: u64,
    /// Provider-returned email for display only, never an identity key.
    pub account_email: Option<String>,
    /// Supports an identity-only provider email confirmation on reconnect.
    pub account_label_supported: bool,
    /// Actual provider-granted permissions; this is not application consent.
    pub scopes: Vec<String>,
    /// Connection selector.
    pub id: Uuid,
    /// Connected service name.
    pub name: String,
    /// Configured connector selector.
    pub connector_id: Uuid,
    /// Verified provider account subject.
    pub account_subject: String,
    /// Effective connection lifecycle.
    pub status: String,
    /// Upstream revocation outcome, independent from local disconnection.
    pub upstream_revocation: String,
    /// Consent generation; reconnect invalidates earlier agent access.
    pub generation: u64,
    /// Current mutation revision.
    pub revision: u64,
}
/// Bounded owner-scoped connections page.
#[derive(Serialize, ToSchema)]
pub struct ConnectionPage {
    /// Safe connection summaries.
    pub items: Vec<ConnectionView>,
    /// Keyset continuation, when the page is full.
    pub next_cursor: Option<String>,
}
fn dto(c: Connection) -> ConnectionView {
    ConnectionView {
        last_connected_at_seconds: c.last_connected_at_seconds,
        provider_tokens_obtained: c.provider_tokens_obtained,
        access_deliveries: c.access_deliveries,
        account_email: c.account_email,
        account_label_supported: c.account_label_supported,
        scopes: c.scopes,
        id: *c.id.as_uuid(),
        name: c.name,
        connector_id: *c.connector_id.as_uuid(),
        account_subject: c.account_subject,
        status: c.status,
        upstream_revocation: c.upstream_revocation,
        generation: c.generation,
        revision: c.revision,
    }
}
/// List safe connections belonging to the current customer.
#[utoipa::path(get,operation_id="connection_list",path="/v1/identity-directories/{identity_directory_id}/me/connections",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Owned connection metadata",body=ConnectionPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let (limit, cursor) = query.validate()?;
    let after = cursor
        .map(|c| Uuid::parse_str(&c).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_cursor"))?;
    let rows = state
        .store
        .connections(
            IdentityDirectoryId::from_uuid(directory),
            &bearer(&headers)?,
            after,
            limit,
        )
        .await?;
    let next_cursor = if rows.len() == usize::from(limit) {
        rows.last().map(|r| r.id.as_uuid().to_string())
    } else {
        None
    };
    Ok(no_store(ConnectionPage {
        items: rows.into_iter().map(dto).collect(),
        next_cursor,
    }))
}
/// Read safe connections belonging to the current customer.
#[utoipa::path(get,operation_id="connection_read",path="/v1/identity-directories/{identity_directory_id}/me/connections/{connection_id}",params(("identity_directory_id"=Uuid,Path), ("connection_id"=Uuid,Path)),responses((status=200,description="Owned connection metadata",body=ConnectionView),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    Ok(no_store(dto(state
        .store
        .connection(
            IdentityDirectoryId::from_uuid(directory),
            &bearer(&headers)?,
            IdentityId::from_uuid(id),
        )
        .await?)))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route("/v1/identity-directories/{identity_directory_id}/me/available-connectors",get(available))
        .route("/v1/identity-directories/{identity_directory_id}/connections/{connector_id}/start", post(start))
        .route("/v1/identity-directories/{identity_directory_id}/connections/{connector_id}/callback", get(callback))
        .route("/v1/identity-directories/{identity_directory_id}/me/connections/{connection_id}/disconnect", post(disconnect))
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/connections",
            get(list),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/connections/{connection_id}",
            get(read),
        )
}

/// Only an owned connection selector may be supplied for reconnect; redirects are deployment-owned.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionStart {
    /// Reconnect all permission records for this owned account in one provider consent.
    #[serde(default)]
    pub reconnect_account: bool,
    /// Confirm the existing Google account email only, without replacing grants or credentials.
    #[serde(default)]
    pub account_label_only: bool,
    /// Requested exact provider scopes, or the configured catalog when absent.
    pub scopes: Option<Vec<String>>,
    /// Omit for a new connection; reconnect must retain the verified upstream account.
    pub reconnect_id: Option<Uuid>,
}
/// Safe callback outcome; no credentials or local session is issued.
#[derive(Serialize, ToSchema)]
pub struct ConnectionResult {
    /// Saved owned connection, absent when consent was cancelled.
    pub connection_id: Option<Uuid>,
}
async fn service(
    state: &BusinessState,
    directory: Uuid,
    connector: Option<Uuid>,
) -> Result<
    crate::connection_authorization::PgConnectionAuthorization<
        crate::vault_store::BorrowedEnvelope<'_, crate::vault_config::VaultCustody>,
        identity_core_adapters::oauth_connector::OAuthConnector,
    >,
    ApiError,
> {
    let custody = state.vault_custody.as_deref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "vault_unavailable",
    ))?;
    let origin = state
        .signing
        .as_ref()
        .and_then(|s| s.ui_origin())
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "hosted_ui_unavailable",
        ))?;
    Ok(crate::connection_authorization::PgConnectionAuthorization {
        requested_scopes: None,
        reconnect_account: false,
        account_label_only: false,
        identities: state.store.clone(),
        envelope: crate::vault_store::BorrowedEnvelope(custody),
        provider: match connector {
            Some(id) => crate::connector_store::provider(&state.store.pool, directory, id).await?,
            None => identity_core_adapters::oauth_connector::OAuthConnector::new(None)
                .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
        },
        deployment: state.deployment_id,
        ui_origin: origin.to_owned(),
    })
}
fn origin(state: &BusinessState, headers: &HeaderMap) -> Result<(), ApiError> {
    let expected = state
        .signing
        .as_ref()
        .and_then(|s| s.ui_origin())
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "hosted_ui_unavailable",
        ))?;
    let values: Vec<_> = headers.get_all("origin").iter().collect();
    if values.len() != 1
        || values[0].to_str().ok()
            != url::Url::parse(expected)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .as_deref()
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "invalid_origin"));
    }
    Ok(())
}
fn proof_cookie(
    directory: Uuid,
    connector: Uuid,
    selector: Uuid,
    value: &str,
    secure: bool,
    age: u16,
) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!("customer_connection_{selector}={value}; Path=/v1/identity-directories/{directory}/connections/{connector}/callback; HttpOnly; SameSite=Lax; Max-Age={age}{}",if secure {"; Secure"} else {""})).map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))
}
/// Starts separate Google Calendar consent for the recently authenticated customer.
#[utoipa::path(post,operation_id="connection_start",path="/v1/identity-directories/{identity_directory_id}/connections/{connector_id}/start",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path)),request_body=ConnectionStart,responses((status=200,description="Provider redirect and HttpOnly browser proof",body=crate::federation_http::ExternalRedirect),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Recent customer authentication required",body=crate::transport::ErrorBody),(status=403,description="Policy or origin denied",body=crate::transport::ErrorBody),(status=503,description="Vault unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn start(
    State(state): State<Arc<BusinessState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path((directory, connector)): Path<(Uuid, Uuid)>,
    crate::transport::SafeJson(input): crate::transport::SafeJson<ConnectionStart>,
) -> Result<Response, ApiError> {
    use customer_identity_application::connection::ConnectionAuthorization;
    origin(&state, &headers)?;
    crate::enrollment_http::limit(&state, directory, peer, &headers, &connector.to_string())
        .await?;
    let mut service = service(&state, directory, Some(connector)).await?;
    service.requested_scopes = input.scopes;
    service.reconnect_account = input.reconnect_account;
    service.account_label_only = input.account_label_only;
    let result = service
        .start_connection(
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(connector),
            &bearer(&headers)?,
            input.reconnect_id.map(IdentityId::from_uuid),
        )
        .await?;
    let url = url::Url::parse(&result.authorization_url)
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let selector = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .and_then(|(_, v)| {
            v.split_once('.')
                .and_then(|(id, _)| Uuid::parse_str(id).ok())
        })
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let mut response = no_store(crate::federation_http::ExternalRedirect {
        authorization_url: result.authorization_url,
    });
    response.headers_mut().insert(
        "set-cookie",
        proof_cookie(
            directory,
            connector,
            selector,
            &result.browser_proof,
            service.ui_origin.starts_with("https://"),
            300,
        )?,
    );
    Ok(response)
}
/// Completes one-use connection consent using the original customer session and browser proof.
#[utoipa::path(get,operation_id="connection_callback",path="/v1/identity-directories/{identity_directory_id}/connections/{connector_id}/callback",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path),crate::federation_http::CallbackQuery),responses((status=200,description="Connected or cancelled",body=ConnectionResult),(status=400,description="Invalid callback",body=crate::transport::ErrorBody),(status=401,description="Invalid customer/browser proof",body=crate::transport::ErrorBody),(status=409,description="Configuration changed",body=crate::transport::ErrorBody),(status=503,description="Provider unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn callback(
    State(state): State<Arc<BusinessState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path((directory, connector)): Path<(Uuid, Uuid)>,
    Query(input): Query<crate::federation_http::CallbackQuery>,
) -> Result<Response, ApiError> {
    use customer_identity_application::connection::{ConnectionAuthorization, ConnectionCallback};
    origin(&state, &headers)?;
    if input.code.is_some() == input.error.is_some()
        || input
            .error
            .as_ref()
            .is_some_and(|e| e.is_empty() || e.len() > 128)
        || input
            .error_description
            .as_ref()
            .is_some_and(|e| e.len() > 1024)
        || input.session_state.as_ref().is_some_and(|e| e.len() > 1024)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let selector = input
        .state
        .split_once('.')
        .and_then(|(s, _)| Uuid::parse_str(s).ok())
        .ok_or(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid_connection_proof",
        ))?;
    crate::enrollment_http::limit(&state, directory, peer, &headers, &selector.to_string()).await?;
    let name = format!("customer_connection_{selector}");
    let mut proofs = Vec::new();
    for value in headers.get_all("cookie") {
        for pair in value
            .to_str()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_cookie"))?
            .split(';')
        {
            if let Some((key, value)) = pair.trim().split_once('=')
                && key == name
            {
                proofs.push(value);
            }
        }
    }
    if proofs.len() != 1 {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid_connection_proof",
        ));
    }
    let service = service(&state, directory, Some(connector)).await?;
    let session = bearer(&headers)?;
    let result = service
        .complete_connection(ConnectionCallback {
            directory: IdentityDirectoryId::from_uuid(directory),
            connector: IdentityId::from_uuid(connector),
            session: &session,
            state: &input.state,
            browser_proof: proofs[0],
            code: input.code.as_deref(),
        })
        .await?;
    let mut response = no_store(ConnectionResult {
        connection_id: result.map(|v| *v.as_uuid()),
    });
    response.headers_mut().insert(
        "set-cookie",
        proof_cookie(
            directory,
            connector,
            selector,
            "",
            service.ui_origin.starts_with("https://"),
            0,
        )?,
    );
    Ok(response)
}
/// Immediately disconnects local authority; upstream revocation is separately reported.
#[utoipa::path(post,operation_id="connection_disconnect",path="/v1/identity-directories/{identity_directory_id}/me/connections/{connection_id}/disconnect",params(("identity_directory_id"=Uuid,Path),("connection_id"=Uuid,Path)),request_body=crate::transport::ExpectedRevision,responses((status=200,description="Locally disconnected",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision changed",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn disconnect(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, connection)): Path<(Uuid, Uuid)>,
    crate::transport::SafeJson(input): crate::transport::SafeJson<
        crate::transport::ExpectedRevision,
    >,
) -> Result<Response, ApiError> {
    use customer_identity_application::connection::ConnectionAuthorization;
    origin(&state, &headers)?;
    service(&state, directory, None)
        .await?
        .disconnect_connection(
            IdentityDirectoryId::from_uuid(directory),
            &bearer(&headers)?,
            IdentityId::from_uuid(connection),
            input.expected_revision,
        )
        .await?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}

/// Customer-visible configured service; no client credentials or administrator controls.
#[derive(Serialize, ToSchema)]
pub struct AvailableConnectorView {
    /// Eligible connector selector.
    pub id: Uuid,
    /// Service display name.
    pub name: String,
}
/// Configured services available for explicit personal consent.
#[derive(Serialize, ToSchema)]
pub struct AvailableConnectors {
    /// Current directory policy may make this empty.
    pub items: Vec<AvailableConnectorView>,
}
/// Lists eligible services for this authenticated customer without exposing connector settings.
#[utoipa::path(get,operation_id="connection_options",path="/v1/identity-directories/{identity_directory_id}/me/available-connectors",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Eligible services",body=AvailableConnectors),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn available(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
) -> Result<Response, ApiError> {
    let rows = state
        .store
        .available_connectors(
            IdentityDirectoryId::from_uuid(directory),
            &bearer(&headers)?,
        )
        .await?;
    let items = if state.vault_custody.is_some() {
        rows.into_iter()
            .map(|r| AvailableConnectorView {
                id: *r.id.as_uuid(),
                name: r.name,
            })
            .collect()
    } else {
        vec![]
    };
    Ok(no_store(AvailableConnectors { items }))
}
