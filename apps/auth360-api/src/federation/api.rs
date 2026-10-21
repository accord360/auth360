use super::{
    providers::Context,
    service::{self, Complete, Completed, Start, Started},
};
use crate::{AppState, error::KernelError, management_identity::no_store_headers};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::{get, post},
};
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub(super) struct LoginProvider {
    id: String,
    name: String,
    kind: String,
    allow_signup: bool,
}
pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/authentication/providers", get(management_providers))
        .route("/authentication/start", post(management_start))
        .route("/authentication/complete", post(management_complete))
        .route(
            "/realm/{realm_id}/authentication/providers",
            get(realm_providers),
        )
        .route("/realm/{realm_id}/authentication/start", post(realm_start))
        .route(
            "/realm/{realm_id}/authentication/complete",
            post(realm_complete),
        )
}
async fn choices(s: &AppState, p: Context) -> Result<Vec<LoginProvider>, KernelError> {
    let mut tx = s.db().begin().await?;
    p.lock(&mut tx).await?;
    let list=sqlx::query_as(&format!("SELECT id,name,kind,allow_signup FROM {}_login_providers p WHERE ({}) AND enabled ORDER BY name,id LIMIT 100",p.prefix(),p.scope("p",1)))
        .bind(&p.realm_id).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(list)
}
#[utoipa::path(get, path = "/authentication/providers", operation_id = "federation_api_management_providers", tag = "federated_authentication",
    responses((status = 200, description = "Success; no-store", body = Vec<LoginProvider>),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn management_providers(
    State(s): State<AppState>,
) -> Result<(HeaderMap, Json<Vec<LoginProvider>>), KernelError> {
    Ok((
        no_store_headers(),
        Json(choices(&s, Context::default()).await?),
    ))
}
#[utoipa::path(get, path = "/realm/{realm_id}/authentication/providers", operation_id = "federation_api_realm_providers", tag = "federated_authentication",
    params(("realm_id" = String, Path, description = "Bound resource identifier")),
    responses((status = 200, description = "Success; no-store", body = Vec<LoginProvider>),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn realm_providers(
    State(s): State<AppState>,
    Path(p): Path<Context>,
) -> Result<(HeaderMap, Json<Vec<LoginProvider>>), KernelError> {
    Ok((no_store_headers(), Json(choices(&s, p).await?)))
}
#[utoipa::path(post, path = "/authentication/start", operation_id = "federation_api_management_start", tag = "federated_authentication",
    request_body = Start,
    responses((status = 200, description = "Success; no-store", body = Started),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn management_start(
    State(s): State<AppState>,
    Json(i): Json<Start>,
) -> Result<(HeaderMap, Json<Started>), KernelError> {
    Ok((
        no_store_headers(),
        Json(service::start(&s, Context::default(), i).await?),
    ))
}
#[utoipa::path(post, path = "/realm/{realm_id}/authentication/start", operation_id = "federation_api_realm_start", tag = "federated_authentication",
    params(("realm_id" = String, Path, description = "Bound resource identifier")),
    request_body = Start,
    responses((status = 200, description = "Success; no-store", body = Started),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn realm_start(
    State(s): State<AppState>,
    Path(p): Path<Context>,
    Json(i): Json<Start>,
) -> Result<(HeaderMap, Json<Started>), KernelError> {
    Ok((no_store_headers(), Json(service::start(&s, p, i).await?)))
}
#[utoipa::path(post, path = "/authentication/complete", operation_id = "federation_api_management_complete", tag = "federated_authentication",
    request_body = Complete,
    responses((status = 200, description = "Success; no-store", body = Completed),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn management_complete(
    State(s): State<AppState>,
    Json(i): Json<Complete>,
) -> Result<(HeaderMap, Json<Completed>), KernelError> {
    Ok((
        no_store_headers(),
        Json(service::complete(&s, Context::default(), i).await?),
    ))
}
#[utoipa::path(post, path = "/realm/{realm_id}/authentication/complete", operation_id = "federation_api_realm_complete", tag = "federated_authentication",
    params(("realm_id" = String, Path, description = "Bound resource identifier")),
    request_body = Complete,
    responses((status = 200, description = "Success; no-store", body = Completed),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn realm_complete(
    State(s): State<AppState>,
    Path(p): Path<Context>,
    Json(i): Json<Complete>,
) -> Result<(HeaderMap, Json<Completed>), KernelError> {
    Ok((no_store_headers(), Json(service::complete(&s, p, i).await?)))
}
