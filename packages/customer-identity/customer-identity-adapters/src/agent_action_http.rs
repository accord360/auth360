//! Retired business-action surface. Provider tools belong to consuming applications.
use crate::{business_http::BusinessState, transport::ApiError};
use axum::{Router, http::StatusCode, routing::post};
use std::sync::Arc;
/// Legacy callers receive explicit migration guidance; no provider dispatch occurs.
#[utoipa::path(post,operation_id="agent_action_execute_retired",path="/v1/identity-directories/{identity_directory_id}/agent-actions/execute",params(("identity_directory_id"=uuid::Uuid,Path)),responses((status=410,description="Business action executor retired; migrate to provider authorization",body=crate::transport::ErrorBody)))]
pub(crate) async fn execute() -> ApiError {
    ApiError(
        StatusCode::GONE,
        "action_executor_retired_use_provider_authorization",
    )
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route(
        "/v1/identity-directories/{identity_directory_id}/agent-actions/execute",
        post(execute),
    )
}
