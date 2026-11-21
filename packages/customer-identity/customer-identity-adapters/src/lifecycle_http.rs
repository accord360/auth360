//! Administrator lifecycle transport; confirmation contains no credentials.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, SafeJson, SafePath as Path},
};
use axum::{Router, extract::State, http::HeaderMap, response::Response, routing::get};
use customer_identity_application::lifecycle::{DeletionPreview, Lifecycle, Target};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Safe deletion impact and cleanup status.
#[derive(Serialize, ToSchema)]
pub struct DeletionView {
    pub name: String,
    pub revision: u64,
    pub snapshot: String,
    pub retired: bool,
    pub owns_dependency: bool,
    pub agents: i64,
    pub connections: i64,
    pub grants: i64,
    pub cleanup_pending: i64,
    pub cleanup_unconfirmed: i64,
    pub cleanup_unsupported: i64,
}
impl From<DeletionPreview> for DeletionView {
    fn from(v: DeletionPreview) -> Self {
        Self {
            name: v.name,
            revision: v.revision,
            snapshot: v.snapshot,
            retired: v.retired,
            owns_dependency: v.owns_dependency,
            agents: v.agents,
            connections: v.connections,
            grants: v.grants,
            cleanup_pending: v.cleanup_pending,
            cleanup_unconfirmed: v.cleanup_unconfirmed,
            cleanup_unsupported: v.cleanup_unsupported,
        }
    }
}
/// Revision and dependency snapshot returned by the preview.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteBody {
    pub expected_revision: u64,
    pub snapshot: String,
}

/// Preview dependency impact within the authorized directory.
#[utoipa::path(get,operation_id="agent_deletion_preview",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/deletion-preview",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),responses((status=200,description="Lifecycle status",body=DeletionView),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Reload dependency preview",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn agent_deletion_preview(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .deletion_preview(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            Target::Agent,
        )
        .await?;
    Ok(no_store(DeletionView::from(result)))
}

/// Permanently retire configuration within the authorized directory.
#[utoipa::path(delete,operation_id="agent_delete",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),request_body=DeleteBody,responses((status=200,description="Lifecycle status",body=DeletionView),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Reload dependency preview",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn agent_delete(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(body): SafeJson<DeleteBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .delete_configuration(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            Target::Agent,
            body.expected_revision,
            body.snapshot,
        )
        .await?;
    Ok(no_store(DeletionView::from(result)))
}

/// Preview dependency impact within the authorized directory.
#[utoipa::path(get,operation_id="connector_deletion_preview",path="/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}/deletion-preview",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path)),responses((status=200,description="Lifecycle status",body=DeletionView),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Reload dependency preview",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn connector_deletion_preview(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .deletion_preview(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            Target::Connector,
        )
        .await?;
    Ok(no_store(DeletionView::from(result)))
}

/// Permanently retire configuration within the authorized directory.
#[utoipa::path(delete,operation_id="connector_delete",path="/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path)),request_body=DeleteBody,responses((status=200,description="Lifecycle status",body=DeletionView),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Reload dependency preview",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn connector_delete(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(body): SafeJson<DeleteBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .delete_configuration(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            Target::Connector,
            body.expected_revision,
            body.snapshot,
        )
        .await?;
    Ok(no_store(DeletionView::from(result)))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}/disable",axum::routing::post(connector_disable)).route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/disable",axum::routing::post(agent_disable))
.route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/deletion-preview",get(agent_deletion_preview))
.route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",axum::routing::delete(agent_delete))
.route("/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}/deletion-preview",get(connector_deletion_preview))
.route("/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",axum::routing::delete(connector_delete))
}

/// Current revision for temporary suspension.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DisableBody {
    pub expected_revision: u64,
}

/// Temporarily disable agent without deleting its dependencies.
#[utoipa::path(post,operation_id="agent_disable",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/disable",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),request_body=DisableBody,responses((status=200,description="Disabled",body=serde_json::Value),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=409,description="Stale or retired",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn agent_disable(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(body): SafeJson<DisableBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    state
        .store
        .disable_configuration(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            Target::Agent,
            body.expected_revision,
        )
        .await?;
    Ok(no_store(serde_json::json!({"disabled":true})))
}

/// Temporarily disable connector without deleting its dependencies.
#[utoipa::path(post,operation_id="connector_disable",path="/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}/disable",params(("identity_directory_id"=Uuid,Path),("connector_id"=Uuid,Path)),request_body=DisableBody,responses((status=200,description="Disabled",body=serde_json::Value),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=409,description="Stale or retired",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn connector_disable(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(body): SafeJson<DisableBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    state
        .store
        .disable_configuration(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            Target::Connector,
            body.expected_revision,
        )
        .await?;
    Ok(no_store(serde_json::json!({"disabled":true})))
}
