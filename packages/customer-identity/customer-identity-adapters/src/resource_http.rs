//! Resource-server and scope HTTP contracts with exact directory authorization.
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
    routing::{delete, get},
};
use customer_identity_application::resource::{
    ResourceAdministration, ResourceScope as DomainScope, ResourceScopes,
    ResourceServer as DomainResource, ResourceSettings, ScopeSettings,
};
use customer_identity_domain::resource::{ResourceSlug, ScopeName};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// ResourceServer contract, separate from persistence models.
#[derive(Serialize, ToSchema)]
pub struct ResourceServer {
    /// Stable resource identity.
    pub id: Uuid,
    /// Immutable directory owner.
    pub identity_directory_id: Uuid,
    /// Immutable scope namespace.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Exact registered audience.
    pub audience: String,
    /// Current eligibility.
    pub enabled: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// CreateResourceServer contract, separate from persistence models.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateResourceServer {
    /// Lowercase resource namespace.
    pub slug: String,
    /// Bounded display name.
    pub name: String,
    /// HTTPS audience or exact loopback HTTP URL.
    pub audience: String,
    /// Initial eligibility.
    pub enabled: bool,
}
/// UpdateResourceServer contract, separate from persistence models.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceServer {
    /// Last observed revision.
    pub expected_revision: u64,
    /// New display name.
    pub name: String,
    /// Exact audience.
    pub audience: String,
    /// Explicit eligibility.
    pub enabled: bool,
}
/// ResourceScope contract, separate from persistence models.
#[derive(Serialize, ToSchema)]
pub struct ResourceScope {
    /// Stable scope identity.
    pub id: Uuid,
    /// Immutable resource owner.
    pub resource_server_id: Uuid,
    /// Exact local scope name.
    pub name: String,
    /// Resource-qualified scope name.
    pub qualified_name: String,
    /// Human-readable explanation.
    pub description: String,
    /// Scope eligibility switch.
    pub enabled: bool,
    /// Requires enabled scope, resource and directory.
    pub eligible: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// CreateResourceScope contract, separate from persistence models.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateResourceScope {
    /// Bounded ASCII scope name.
    pub name: String,
    /// Description up to 1000 characters.
    pub description: String,
}
/// UpdateResourceScope contract, separate from persistence models.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceScope {
    /// Last observed scope revision.
    pub expected_revision: u64,
    /// New explanation.
    pub description: String,
    /// Explicit scope eligibility.
    pub enabled: bool,
}
/// ResourceServerPage contract, separate from persistence models.
#[derive(Serialize, ToSchema)]
pub struct ResourceServerPage {
    /// Authorized resource page.
    pub items: Vec<ResourceServer>,
    /// Next UUID cursor when more may exist.
    pub next_cursor: Option<String>,
}
/// ResourceScopePage contract, separate from persistence models.
#[derive(Serialize, ToSchema)]
pub struct ResourceScopePage {
    /// Authorized scope page.
    pub items: Vec<ResourceScope>,
    /// Next UUID cursor when more may exist.
    pub next_cursor: Option<String>,
}
/// Projects only public resource metadata.
fn resource(value: DomainResource) -> ResourceServer {
    ResourceServer {
        id: *value.id.as_uuid(),
        identity_directory_id: *value.directory.as_uuid(),
        slug: value.slug.as_str().into(),
        name: value.name,
        audience: value.audience,
        enabled: value.enabled,
        revision: value.revision,
    }
}
/// Projects current eligibility without implying a grant.
fn scope(value: DomainScope) -> ResourceScope {
    ResourceScope {
        id: *value.id.as_uuid(),
        resource_server_id: *value.resource.as_uuid(),
        name: value.name.as_str().into(),
        qualified_name: value.qualified_name,
        description: value.description,
        enabled: value.enabled,
        eligible: value.eligible,
        revision: value.revision,
    }
}
/// Validates bounded UUID keyset pagination.
fn page(input: PageQuery) -> Result<(u16, Option<IdentityId>), ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    Ok((limit, after))
}
/// Authorized create operation with sanitized errors.
#[utoipa::path(post,operation_id="admin_resource_create",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers",params(("identity_directory_id"=Uuid,Path)),request_body=CreateResourceServer,responses((status=200,description="Operation completed",body=ResourceServer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateResourceServer>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let slug = ResourceSlug::new(input.slug)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_resource"))?;
    Ok(no_store(resource(
        state
            .store
            .create_resource(
                actor,
                dir,
                slug,
                ResourceSettings {
                    name: input.name,
                    audience: input.audience,
                    enabled: input.enabled,
                },
            )
            .await?,
    )))
}
/// Authorized read operation with sanitized errors.
#[utoipa::path(get,operation_id="admin_resource_read",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),responses((status=200,description="Operation completed",body=ResourceServer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(resource(
        state
            .store
            .read_resource(actor, dir, IdentityId::from_uuid(id))
            .await?,
    )))
}
/// Authorized list operation with sanitized errors.
#[utoipa::path(get,operation_id="admin_resource_list",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=ResourceServerPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let (limit, after) = page(input)?;
    let items = state
        .store
        .list_resources(actor, dir, after, limit)
        .await?
        .into_iter()
        .map(resource)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(ResourceServerPage { items, next_cursor }))
}
/// Authorized update operation with sanitized errors.
#[utoipa::path(patch,operation_id="admin_resource_update",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=UpdateResourceServer,responses((status=200,description="Operation completed",body=ResourceServer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateResourceServer>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(resource(
        state
            .store
            .update_resource(
                actor,
                dir,
                IdentityId::from_uuid(id),
                input.expected_revision,
                ResourceSettings {
                    name: input.name,
                    audience: input.audience,
                    enabled: input.enabled,
                },
            )
            .await?,
    )))
}
/// Authorized retire operation with sanitized errors.
#[utoipa::path(delete,operation_id="admin_resource_retire",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn retire(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    state
        .store
        .retire_resource(actor, dir, IdentityId::from_uuid(id), input.validate()?)
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Authorized create scope operation with sanitized errors.
#[utoipa::path(post,operation_id="admin_resource_create_scope",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes",params(("identity_directory_id"=Uuid,Path),("resource_server_id"=Uuid,Path)),request_body=CreateResourceScope,responses((status=200,description="Operation completed",body=ResourceScope),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create_scope(
    State(state): State<Arc<BusinessState>>,
    Path((directory, parent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateResourceScope>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let name = ScopeName::new(input.name)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_scope"))?;
    Ok(no_store(scope(
        state
            .store
            .create_scope(
                actor,
                dir,
                IdentityId::from_uuid(parent),
                name,
                input.description,
            )
            .await?,
    )))
}
/// Authorized list scopes operation with sanitized errors.
#[utoipa::path(get,operation_id="admin_resource_list_scopes",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes",params(("identity_directory_id"=Uuid,Path),("resource_server_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=ResourceScopePage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list_scopes(
    State(state): State<Arc<BusinessState>>,
    Path((directory, parent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let (limit, after) = page(input)?;
    let items = state
        .store
        .list_scopes(
            actor,
            dir,
            Some(IdentityId::from_uuid(parent)),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(scope)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(ResourceScopePage { items, next_cursor }))
}
/// Authorized catalog operation with sanitized errors.
#[utoipa::path(get,operation_id="admin_resource_catalog",path="/v1/admin/identity-directories/{identity_directory_id}/scope-catalog",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=ResourceScopePage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn catalog(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let (limit, after) = page(input)?;
    let items = state
        .store
        .list_scopes(actor, dir, None, after, limit)
        .await?
        .into_iter()
        .map(scope)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(ResourceScopePage { items, next_cursor }))
}
/// Authorized update scope operation with sanitized errors.
#[utoipa::path(patch,operation_id="admin_resource_update_scope",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{scope_id}",params(("identity_directory_id"=Uuid,Path),("resource_server_id"=Uuid,Path),("scope_id"=Uuid,Path)),request_body=UpdateResourceScope,responses((status=200,description="Operation completed",body=ResourceScope),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update_scope(
    State(state): State<Arc<BusinessState>>,
    Path((directory, parent, id)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateResourceScope>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(scope(
        state
            .store
            .update_scope(
                actor,
                dir,
                IdentityId::from_uuid(parent),
                IdentityId::from_uuid(id),
                input.expected_revision,
                ScopeSettings {
                    description: input.description,
                    enabled: input.enabled,
                },
            )
            .await?,
    )))
}
/// Authorized retire scope operation with sanitized errors.
#[utoipa::path(delete,operation_id="admin_resource_retire_scope",path="/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{id}",params(("identity_directory_id"=Uuid,Path),("resource_server_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn retire_scope(
    State(state): State<Arc<BusinessState>>,
    Path((directory, parent, id)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    state
        .store
        .retire_scope(
            actor,
            dir,
            IdentityId::from_uuid(parent),
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Composes the implemented resource operations.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
.route("/v1/admin/identity-directories/{identity_directory_id}/resource-servers",get(list).post(create))
.route("/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",get(read).patch(update).delete(retire))
.route("/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes",get(list_scopes).post(create_scope))
.route("/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{id}",delete(retire_scope).patch(update_scope))
.route("/v1/admin/identity-directories/{identity_directory_id}/scope-catalog",get(catalog))
}
