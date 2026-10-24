//! Provider administration transport; all secrets remain write-only inputs.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{
        ApiError, Completed, ExpectedRevision, PageQuery, SafeJson, SafePath as Path,
        SafeQuery as Query,
    },
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{delete, get, patch, post},
};
use customer_identity_application::provider::Providers;
use customer_identity_domain::provider::ProviderRegistration;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Safe provider projection.
#[derive(Serialize, ToSchema)]
pub struct IdentityProvider {
    /// Directory-local provider.
    pub id: Uuid,
    /// Display label.
    pub name: String,
    /// Google, Microsoft or oidc.
    #[schema(schema_with = crate::transport::provider_kind_schema)]
    pub kind: String,
    /// Exact immutable issuer.
    pub issuer: String,
    /// Upstream client identifier.
    pub client_id: String,
    /// Current login/link eligibility.
    pub enabled: bool,
    /// Secret existence only.
    pub has_secret: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Creates a disabled provider after constrained discovery; secret/enable are explicit follow-ups.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateIdentityProvider {
    /// Display name.
    pub name: String,
    /// Google, microsoft or oidc.
    #[schema(schema_with = crate::transport::provider_kind_schema)]
    pub kind: String,
    /// Exact issuer; Microsoft requires an explicit tenant UUID.
    pub issuer: String,
    /// Registered upstream client identifier.
    pub client_id: String,
}
/// Provider identity is immutable; changing policy invalidates older external method evidence.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateIdentityProvider {
    /// Exact current revision.
    pub expected_revision: u64,
    /// Display name.
    pub name: String,
    /// Whether login and explicit linking may use this provider.
    pub enabled: bool,
}
/// Write-only provider secret replacement.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceProviderSecret {
    /// Exact current revision.
    pub expected_revision: u64,
    /// Upstream secret, protected under fresh version-bound custody.
    pub secret: String,
}
/// Bounded metadata page.
#[derive(Serialize, ToSchema)]
pub struct ProviderPage {
    /// Visible providers.
    pub items: Vec<IdentityProvider>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// Projects only approved metadata.
fn dto(v: customer_identity_application::provider::Provider) -> IdentityProvider {
    IdentityProvider {
        id: *v.id.as_uuid(),
        name: v.name,
        kind: v.kind,
        issuer: v.issuer,
        client_id: v.client_id,
        enabled: v.enabled,
        has_secret: v.has_secret,
        revision: v.revision,
    }
}

/// Create provider configuration with exact directory authority.
#[utoipa::path(post,operation_id="provider_create",path="/v1/admin/identity-directories/{identity_directory_id}/identity-providers",params(("identity_directory_id"=Uuid,Path)),request_body=CreateIdentityProvider,responses((status=200,description="Completed",body=IdentityProvider),(status=400,description="Invalid provider configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    SafeJson(input): SafeJson<CreateIdentityProvider>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    Ok(no_store(dto(store
        .create_provider(
            actor,
            directory,
            ProviderRegistration {
                name: input.name,
                kind: input.kind,
                issuer: input.issuer,
                client_id: input.client_id,
            },
        )
        .await?)))
}

/// List provider configuration with exact directory authority.
#[utoipa::path(get,operation_id="provider_list",path="/v1/admin/identity-directories/{identity_directory_id}/identity-providers",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Completed",body=ProviderPage),(status=400,description="Invalid provider configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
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
        .providers(actor, directory, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(ProviderPage { items, next_cursor }))
}

/// Read provider configuration with exact directory authority.
#[utoipa::path(get,operation_id="provider_read",path="/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path)),responses((status=200,description="Completed",body=IdentityProvider),(status=400,description="Invalid provider configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    Ok(no_store(dto(store
        .provider(actor, directory, IdentityId::from_uuid(id))
        .await?)))
}

/// Update provider configuration with exact directory authority.
#[utoipa::path(patch,operation_id="provider_update",path="/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path)),request_body=UpdateIdentityProvider,responses((status=200,description="Completed",body=IdentityProvider),(status=400,description="Invalid provider configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<UpdateIdentityProvider>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    Ok(no_store(dto(store
        .update_provider(
            actor,
            directory,
            IdentityId::from_uuid(id),
            input.expected_revision,
            input.name,
            input.enabled,
        )
        .await?)))
}

/// Retire provider configuration with exact directory authority.
#[utoipa::path(delete,operation_id="provider_retire",path="/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid provider configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn retire(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    store
        .retire_provider(
            actor,
            directory,
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Secret provider configuration with exact directory authority.
#[utoipa::path(post,operation_id="provider_secret",path="/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}/secret",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path)),request_body=ReplaceProviderSecret,responses((status=200,description="Completed",body=IdentityProvider),(status=400,description="Invalid provider configuration",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn secret(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ReplaceProviderSecret>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let store = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    Ok(no_store(dto(store
        .replace_provider_secret(
            actor,
            directory,
            IdentityId::from_uuid(id),
            input.expected_revision,
            input.secret,
        )
        .await?)))
}

/// Mounts independently authorized provider configuration routes.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/admin/identity-directories/{identity_directory_id}/identity-providers",post(create)).route("/v1/admin/identity-directories/{identity_directory_id}/identity-providers",get(list)).route("/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",get(read)).route("/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",patch(update)).route("/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",delete(retire)).route("/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}/secret",post(secret))
}
