//! Connected-app admin transport. Credentials are write-only and never projected.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    connector_store::PgConnectorStore,
    transport::{ApiError, SafeJson, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use customer_identity_application::connector::{ConfigureConnector, ConnectorSearch, Connectors};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
/// Supported connected-service catalog.
#[derive(ToSchema)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum ConnectorKind {
    GoogleCalendar,
    GoogleGmail,
    Oauth2,
    Salesforce,
}
/// Safe connector view; stored secrets never leave custody.
#[derive(Serialize, ToSchema)]
pub struct ConnectorView {
    /// Immutable directory-owned Connected app parent key.
    pub connected_app_id: Uuid,
    /// Exact provider-defined OAuth scope catalog; no local action aliases.
    pub scopes: Vec<String>,
    /// Connector identifier.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Connector type selected from the supported catalog.
    #[serde(default = "default_kind")]
    #[schema(value_type = ConnectorKind)]
    pub kind: String,
    /// Non-secret fixed endpoint and scope configuration; absent for Google Calendar.
    pub configuration: Option<String>,
    /// Provider OAuth application client ID.
    pub client_id: String,
    /// Whether customer connections are enabled.
    pub enabled: bool,
    /// Secret existence only; replacement is write-only.
    pub has_secret: bool,
    /// Current revision for safe updates.
    pub revision: u64,
    /// Register this exact URL in the provider authorized redirect URIs.
    pub callback_url: String,
}
/// Bounded connector list.
#[derive(Serialize, ToSchema)]
pub struct ConnectorPage {
    /// Persisted directory-owned Connected apps, including apps without configurations.
    pub connected_apps: Vec<ConnectedAppView>,
    /// Configured connected apps.
    pub items: Vec<ConnectorView>,
    /// Last immutable key; supply as cursor to continue the same search.
    pub next_cursor: Option<String>,
    /// Complete non-retired configuration counts by provider in the authorized directory.
    pub provider_counts: BTreeMap<String, u64>,
}
/// Safe Connected app parent metadata; never includes OAuth credentials.
#[derive(Serialize, ToSchema)]
pub struct ConnectedAppView {
    /// Immutable directory-owned Connected app key.
    pub id: Uuid,
    /// Protocol adapter kind.
    #[schema(value_type = ConnectorKind)]
    pub kind: String,
    /// Recognizable Connected app name.
    pub name: String,
    /// Complete non-retired OAuth configuration count.
    pub configuration_count: u64,
}
/// Optional bounded catalog filters; an unfiltered no-query request retains setup compatibility.
#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in=Query)]
pub struct ConnectorListQuery {
    /// Persisted Connected app parent in this directory.
    pub connected_app_id: Option<Uuid>,
    /// Fixed provider kind: salesforce, google_gmail, google_calendar or oauth2.
    pub kind: Option<String>,
    /// Literal case-insensitive configuration label or immutable-key substring, at most 128 bytes.
    pub q: Option<String>,
    /// Page size, one through one hundred; filtered requests default to twenty-five.
    pub limit: Option<u16>,
    /// Last immutable key from the preceding matching page.
    pub cursor: Option<Uuid>,
}
/// Provider credentials are configured here, not through deployment environment variables.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigureConnectorBody {
    /// Exact provider-defined OAuth scopes, never Auth360 action names.
    pub scopes: Option<Vec<String>>,
    /// A recognizable name for this connected app.
    pub name: String,
    /// Connector type selected from the supported catalog.
    #[serde(default = "default_kind")]
    #[schema(value_type = ConnectorKind)]
    pub kind: String,
    /// Non-secret fixed endpoint and scope configuration; absent for Google Calendar.
    pub configuration: Option<String>,
    /// Copy the confidential OAuth application client ID from your provider.
    pub client_id: String,
    /// Write-only provider client secret. Leave absent to preserve the stored secret.
    #[schema(write_only=true,format=Password)]
    pub client_secret: Option<String>,
    /// Enable only after registering the exact callback and permitted provider test users.
    pub enabled: bool,
    /// Required on update; omit when creating.
    pub expected_revision: Option<u64>,
}
fn default_kind() -> String {
    "google_calendar".into()
}
fn store(state: &BusinessState) -> Result<PgConnectorStore, ApiError> {
    Ok(PgConnectorStore {
        identities: state.store.clone(),
        deployment: state.deployment_id,
        custody: state.vault_custody.clone().ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault_unavailable",
        ))?,
    })
}
fn dto(
    state: &BusinessState,
    directory: Uuid,
    row: customer_identity_application::connector::Connector,
) -> ConnectorView {
    let origin = state
        .signing
        .as_ref()
        .and_then(|s| s.ui_origin())
        .unwrap_or(&state.public_origin);
    ConnectorView {
        connected_app_id: *row.connected_app_id.as_uuid(),
        scopes: row.scopes,
        id: *row.id.as_uuid(),
        name: row.name,
        kind: row.kind,
        configuration: row.configuration,
        client_id: row.client_id,
        enabled: row.enabled,
        has_secret: row.has_secret,
        revision: row.revision,
        callback_url: format!(
            "{origin}/v1/identity-directories/{directory}/connections/{}/callback",
            row.id.as_uuid()
        ),
    }
}
/// List connected-app configuration with directory-scoped authority.
#[utoipa::path(get,operation_id="connector_list",path="/v1/admin/identity-directories/{identity_directory_id}/connectors",params(("identity_directory_id"=Uuid,Path),ConnectorListQuery),responses((status=200,description="Completed",body=ConnectorPage),(status=400,description="Invalid configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Configure independent vault custody",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    Query(query): Query<ConnectorListQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let store = store(&state)?;
    let complete = query.limit.is_none()
        && query.kind.is_none()
        && query.q.is_none()
        && query.cursor.is_none()
        && query.connected_app_id.is_none();
    let page = store
        .search_connectors(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            ConnectorSearch {
                connected_app: query.connected_app_id.map(IdentityId::from_uuid),
                kind: query.kind,
                query: query.q.unwrap_or_default(),
                limit: query.limit.unwrap_or(if complete { 100 } else { 25 }),
                after: query.cursor.map(IdentityId::from_uuid),
            },
        )
        .await?;
    if complete && page.next.is_some() {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "catalog_requires_pagination",
        ));
    }
    Ok(no_store(ConnectorPage {
        items: page
            .items
            .into_iter()
            .map(|row| dto(&state, directory, row))
            .collect(),
        next_cursor: page.next.map(|id| id.as_uuid().to_string()),
        provider_counts: page.provider_counts,
        connected_apps: page
            .connected_apps
            .into_iter()
            .map(|app| ConnectedAppView {
                id: *app.id.as_uuid(),
                kind: app.kind,
                name: app.name,
                configuration_count: app.configuration_count,
            })
            .collect(),
    }))
}
/// Read connected-app configuration with directory-scoped authority.
#[utoipa::path(get,operation_id="connector_read",path="/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path)),responses((status=200,description="Completed",body=ConnectorView),(status=400,description="Invalid configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Configure independent vault custody",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let store = store(&state)?;
    Ok(no_store(dto(
        &state,
        directory,
        store
            .connector(
                actor,
                IdentityDirectoryId::from_uuid(directory),
                IdentityId::from_uuid(id),
            )
            .await?,
    )))
}
/// Create connected-app configuration with directory-scoped authority.
#[utoipa::path(post,operation_id="connector_create",path="/v1/admin/identity-directories/{identity_directory_id}/connectors",params(("identity_directory_id"=Uuid,Path)),request_body=ConfigureConnectorBody,responses((status=200,description="Completed",body=ConnectorView),(status=400,description="Invalid configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Configure independent vault custody",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    SafeJson(input): SafeJson<ConfigureConnectorBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let store = store(&state)?;
    let row = store
        .configure_connector(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            None,
            ConfigureConnector {
                scopes: input.scopes,
                name: input.name,
                kind: input.kind,
                configuration: input.configuration,
                client_id: input.client_id,
                client_secret: input.client_secret,
                enabled: input.enabled,
                expected_revision: input.expected_revision,
            },
        )
        .await?;
    Ok(no_store(dto(&state, directory, row)))
}
/// Update connected-app configuration with directory-scoped authority.
#[utoipa::path(patch,operation_id="connector_update",path="/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path)),request_body=ConfigureConnectorBody,responses((status=200,description="Completed",body=ConnectorView),(status=400,description="Invalid configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Configure independent vault custody",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ConfigureConnectorBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let store = store(&state)?;
    let row = store
        .configure_connector(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            Some(IdentityId::from_uuid(id)),
            ConfigureConnector {
                scopes: input.scopes,
                name: input.name,
                kind: input.kind,
                configuration: input.configuration,
                client_id: input.client_id,
                client_secret: input.client_secret,
                enabled: input.enabled,
                expected_revision: input.expected_revision,
            },
        )
        .await?;
    Ok(no_store(dto(&state, directory, row)))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/connectors",
            get(list).post(create),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",
            get(read).patch(update),
        )
}
