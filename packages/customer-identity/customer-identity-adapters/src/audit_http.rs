//! Bounded sanitized audit transport.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, PageQuery, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use customer_identity_application::audit::AuditReader;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Sanitized immutable audit event.
#[derive(Serialize, ToSchema)]
pub struct AuditEvent {
    /// Event selector.
    pub id: Uuid,
    /// Explicit attribution plane.
    pub plane: &'static str,
    /// Authenticated actor, when present.
    pub actor_id: Option<Uuid>,
    /// Server-selected action.
    pub action: String,
    /// Non-secret target.
    pub target_id: Uuid,
    /// Unix occurrence time.
    pub occurred_at_seconds: i64,
}
/// Bounded audit event page.
#[derive(Serialize, ToSchema)]
pub struct AuditPage {
    /// Exact-directory events only.
    pub items: Vec<AuditEvent>,
    /// UUID keyset continuation.
    pub next_cursor: Option<String>,
}
/// Reads only the selected directory's safe event metadata.
#[utoipa::path(get,operation_id="audit_events",path="/v1/admin/identity-directories/{identity_directory_id}/audit-events",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Scoped audit events",body=AuditPage),(status=400,description="Invalid pagination",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let (limit, after) = query.validate()?;
    let after = after
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let items: Vec<_> = state
        .store
        .audit_events(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(|v| AuditEvent {
            id: *v.id.as_uuid(),
            plane: v.plane,
            actor_id: v.actor.map(|v| *v.as_uuid()),
            action: v.action,
            target_id: *v.target.as_uuid(),
            occurred_at_seconds: v.occurred_at_seconds,
        })
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(AuditPage { items, next_cursor }))
}
/// Mounts the exact-directory audit reader.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route(
        "/v1/admin/identity-directories/{identity_directory_id}/audit-events",
        get(list),
    )
}
