//! Safe authenticated customer agent approvals, separate from personal connections.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, PageQuery, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
};
use customer_identity_application::agent_access::{AgentAccess, AgentAccessManagement};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Owned metadata only; no tokens or encrypted credentials.
#[derive(Serialize, ToSchema)]
pub struct AgentAccessView {
    /// Delegation selector.
    pub id: Uuid,
    /// Registered agent name.
    pub name: String,
    /// Connected service display name.
    pub service: String,
    /// Verified account subject.
    pub account_subject: String,
    /// Approved action.
    pub action: String,
    /// Current consent state.
    pub status: String,
    /// Exclusive expiry in Unix seconds.
    pub expires_at: i64,
    /// Maximum admitted requests.
    pub call_limit: u32,
    /// Consumed requests, including failed admitted calls.
    pub admitted_calls: u32,
    /// Last safe execution outcome; calendar contents are never persisted.
    pub last_outcome: Option<String>,
}
/// Bounded owner-scoped approvals page.
#[derive(Serialize, ToSchema)]
pub struct AgentAccessPage {
    /// Safe approval summaries.
    pub items: Vec<AgentAccessView>,
    /// Keyset continuation, when the page is full.
    pub next_cursor: Option<String>,
}
fn dto(c: AgentAccess) -> AgentAccessView {
    AgentAccessView {
        id: *c.id.as_uuid(),
        name: c.name,
        service: c.service,
        account_subject: c.account_subject,
        action: c.action,
        status: c.status,
        expires_at: c.expires_at,
        call_limit: c.call_limit,
        admitted_calls: c.admitted_calls,
        last_outcome: c.last_outcome,
    }
}
/// List safe approvals belonging to the current customer.
#[utoipa::path(get,operation_id="agent_access_list",path="/v1/identity-directories/{identity_directory_id}/me/agent-grants",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Owned approval metadata",body=AgentAccessPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
        .agent_access(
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
    Ok(no_store(AgentAccessPage {
        items: rows.into_iter().map(dto).collect(),
        next_cursor,
    }))
}
/// Read safe approvals belonging to the current customer.
#[utoipa::path(get,operation_id="agent_access_read",path="/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}",params(("identity_directory_id"=Uuid,Path), ("grant_id"=Uuid,Path)),responses((status=200,description="Owned approval metadata",body=AgentAccessView),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    Ok(no_store(dto(state
        .store
        .agent_access_detail(
            IdentityDirectoryId::from_uuid(directory),
            &bearer(&headers)?,
            IdentityId::from_uuid(id),
        )
        .await?)))
}

/// Revokes owned agent authority without disconnecting the upstream service.
#[utoipa::path(post,operation_id="agent_access_revoke",path="/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}/revoke",params(("identity_directory_id"=Uuid,Path),("grant_id"=Uuid,Path)),responses((status=200,description="Revoked",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn revoke(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    state
        .store
        .revoke_agent_access(
            IdentityDirectoryId::from_uuid(directory),
            &bearer(&headers)?,
            IdentityId::from_uuid(id),
        )
        .await?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/agent-grants",
            get(list),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}",
            get(read),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}/revoke",
            post(revoke),
        )
}
