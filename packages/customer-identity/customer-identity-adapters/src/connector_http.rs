//! Connected-app admin transport. Credentials are write-only and never projected.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    connector_store::PgConnectorStore,
    transport::{ApiError, SafeJson, SafePath as Path},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use customer_identity_application::connector::{ConfigureConnector, Connectors};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Supported connected-service catalog.
#[derive(ToSchema)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum ConnectorKind {
    GoogleCalendar,
    Oauth2,
    Salesforce,
}
/// Safe connector view; stored secrets never leave custody.
#[derive(Serialize, ToSchema)]
pub struct ConnectorView {
    /// Linked local action resource server.
    pub resource_server_id: Uuid,
    /// Linked supported local action scope.
    pub action_scope_id: Uuid,
    /// Supported executable action; distinct from provider OAuth permissions.
    pub action: String,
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
    /// Configured connected apps.
    pub items: Vec<ConnectorView>,
    /// This bounded setup catalog has no next page.
    pub next_cursor: Option<String>,
}
/// Provider credentials are configured here, not through deployment environment variables.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigureConnectorBody {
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
        resource_server_id: *row.resource_server_id.as_uuid(),
        action_scope_id: *row.action_scope_id.as_uuid(),
        action: if row.kind == "google_calendar" {
            "calendar.availability.read"
        } else {
            "service.read"
        }
        .into(),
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
#[utoipa::path(get,operation_id="connector_list",path="/v1/admin/identity-directories/{identity_directory_id}/connectors",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Completed",body=ConnectorPage),(status=400,description="Invalid configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Configure independent vault custody",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let store = store(&state)?;
    let items = store
        .connectors(actor, IdentityDirectoryId::from_uuid(directory))
        .await?
        .into_iter()
        .map(|r| dto(&state, directory, r))
        .collect();
    Ok(no_store(ConnectorPage {
        items,
        next_cursor: None,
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
