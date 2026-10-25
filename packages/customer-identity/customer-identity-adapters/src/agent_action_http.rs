//! Fixed connected-action transport; body arguments cannot select an actor or connection.
use crate::{
    business_http::{BusinessState, no_store},
    transport::{ApiError, SafeJson, SafePath as Path},
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Sole supported action arguments. Unknown fields are rejected.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecuteAction {
    /// Must be calendar.availability.read.
    pub action: String,
    /// Idempotency key bound to this action, consent and normalized window.
    pub operation_key: String,
    /// RFC 3339 start, no earlier than now.
    pub start: Option<String>,
    /// RFC 3339 end, at most 24 hours later and within the next seven days.
    pub end: Option<String>,
}
/// Projected busy interval without calendar event data.
#[derive(Serialize, ToSchema)]
pub struct BusyInterval {
    /// Inclusive RFC 3339 start.
    pub start: String,
    /// Exclusive RFC 3339 end.
    pub end: String,
}
/// No provider credentials or raw provider response is returned.
#[derive(Serialize, ToSchema)]
pub struct ActionResult {
    /// Durable outcome, including unknown/previously recorded outcomes.
    pub outcome: String,
    /// Present only for the current successful read; retries return status only.
    pub busy: Vec<BusyInterval>,
    /// Explicitly permitted scalar response fields, never provider credentials.
    pub fields: std::collections::BTreeMap<String, String>,
}
/// Executes a bounded primary-calendar read under a customer-subject delegated token.
#[utoipa::path(post,operation_id="agent_action_execute",path="/v1/identity-directories/{identity_directory_id}/agent-actions/execute",params(("identity_directory_id"=Uuid,Path)),request_body=ExecuteAction,responses((status=200,description="Projected result or safe outcome",body=ActionResult),(status=400,description="Unsupported action or arguments",body=crate::transport::ErrorBody),(status=401,description="Invalid delegated token",body=crate::transport::ErrorBody),(status=403,description="Delegation denied",body=crate::transport::ErrorBody),(status=409,description="Operation conflict or reconnect required",body=crate::transport::ErrorBody),(status=429,description="Retry later",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn execute(
    State(state): State<Arc<BusinessState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    SafeJson(input): SafeJson<ExecuteAction>,
) -> Result<Response, ApiError> {
    if !matches!(
        input.action.as_str(),
        "calendar.availability.read" | "service.read"
    ) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "unsupported_action"));
    }
    let (start, end) = if input.action == "calendar.availability.read" {
        (
            input
                .start
                .as_deref()
                .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_window"))?
                .parse()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_window"))?,
            input
                .end
                .as_deref()
                .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_window"))?
                .parse()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_window"))?,
        )
    } else {
        if input.start.is_some() || input.end.is_some() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_arguments"));
        }
        (jiff::Timestamp::now(), jiff::Timestamp::now())
    };
    if headers.get_all("authorization").iter().count() != 1
        || headers.get_all("dpop").iter().count() > 1
    {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_token"));
    }
    let header = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    let (scheme, token) = header
        .split_once(' ')
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    if scheme != "Bearer" && scheme != "DPoP" {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_token"));
    }
    crate::enrollment_http::limit(&state, directory, peer, &headers, "agent-actions").await?;
    let signing = state.signing.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_unavailable",
    ))?;
    let custody = state.vault_custody.as_deref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "vault_unavailable",
    ))?;
    let vault = crate::vault_store::PgVaultStore::new(
        state.store.clone(),
        crate::vault_store::BorrowedEnvelope(custody),
        crate::vault_store::PRODUCT,
        state.deployment_id,
    );
    let audience = format!(
        "{}/directories/{directory}/agent-actions",
        state.public_origin
    );
    let endpoint = format!(
        "{}/v1/identity-directories/{directory}/agent-actions/execute",
        state.public_origin
    );
    let preflight = customer_identity_application::agent_runtime::RuntimeAuthentication {
        directory: identity_core_domain::identity::IdentityDirectoryId::from_uuid(directory),
        access_token: token,
        audience: &audience,
        endpoint: &endpoint,
        proof_scheme: scheme == "DPoP",
        dpop: headers.get("dpop").and_then(|v| v.to_str().ok()),
    };
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let principal = crate::agent_runtime::authenticate_runtime_tx(&mut tx, &preflight, false)
        .await
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "delegation_denied"))?;
    let connector:Uuid=sqlx::query_scalar("SELECT connector_id FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3").bind(directory).bind(principal.connection.as_uuid()).bind(principal.customer.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|ApiError(StatusCode::FORBIDDEN,"delegation_denied"))?;
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let provider =
        crate::connector_store::provider(&state.store.pool, directory, connector).await?;
    let result = crate::agent_execution::execute_action(
        signing,
        &vault,
        &provider,
        customer_identity_application::agent_runtime::RuntimeAuthentication {
            directory: identity_core_domain::identity::IdentityDirectoryId::from_uuid(directory),
            access_token: token,
            audience: &audience,
            endpoint: &endpoint,
            proof_scheme: scheme == "DPoP",
            dpop: headers.get("dpop").and_then(|v| v.to_str().ok()),
        },
        &input.operation_key,
        &input.action,
        start,
        end,
    )
    .await
    .map_err(|e| {
        use crate::agent_execution::ExecutionError::*;
        match e {
            Denied => ApiError(StatusCode::FORBIDDEN, "delegation_denied"),
            Conflict => ApiError(StatusCode::CONFLICT, "operation_conflict"),
            Reconnect => ApiError(StatusCode::CONFLICT, "reconnect_required"),
            RetryLater => ApiError(StatusCode::TOO_MANY_REQUESTS, "retry_later"),
            Unavailable => ApiError(StatusCode::SERVICE_UNAVAILABLE, "provider_unavailable"),
            Invalid => ApiError(StatusCode::BAD_REQUEST, "invalid_request"),
        }
    })?;
    Ok(no_store(ActionResult {
        outcome: result.outcome,
        fields: result.fields.into_iter().collect(),
        busy: result
            .busy
            .into_iter()
            .map(|b| BusyInterval {
                start: b.start.to_string(),
                end: b.end.to_string(),
            })
            .collect(),
    }))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route(
        "/v1/identity-directories/{identity_directory_id}/agent-actions/execute",
        post(execute),
    )
}
