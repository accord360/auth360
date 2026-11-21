//! Role definitions and direct/group mapping HTTP contracts.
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
use customer_identity_application::role::{
    Role as DomainRole, RoleAdministration, RoleMapping as DomainMapping, RoleMappings,
};
use customer_identity_domain::role::{RoleSettings, RoleSubject};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// CreateRole contract; administrative permissions are never accepted as scopes.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRole {
    /// Bounded display name.
    pub name: String,
    /// Whether the role contributes authority.
    pub enabled: bool,
    /// Unique same-directory resource scope IDs, at most 100.
    pub scope_ids: Vec<Uuid>,
}
/// UpdateRole contract; administrative permissions are never accepted as scopes.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRole {
    /// Last observed revision.
    pub expected_revision: u64,
    /// Bounded display name.
    pub name: String,
    /// Whether the role contributes authority.
    pub enabled: bool,
    /// Unique same-directory resource scope IDs, at most 100.
    pub scope_ids: Vec<Uuid>,
}
/// Role contract; administrative permissions are never accepted as scopes.
#[derive(Serialize, ToSchema)]
pub struct Role {
    /// Stable role identity.
    pub id: Uuid,
    /// Immutable directory owner.
    pub identity_directory_id: Uuid,
    /// Bounded display name.
    pub name: String,
    /// Whether the role contributes authority.
    pub enabled: bool,
    /// Unique same-directory resource scope IDs, at most 100.
    pub scope_ids: Vec<Uuid>,
    /// Optimistic revision.
    pub revision: u64,
}
/// RolePage contract; administrative permissions are never accepted as scopes.
#[derive(Serialize, ToSchema)]
pub struct RolePage {
    /// Authorized role page.
    pub items: Vec<Role>,
    /// Next UUID keyset when more may exist.
    pub next_cursor: Option<String>,
}
/// CreateRoleMapping contract; administrative permissions are never accepted as scopes.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRoleMapping {
    /// Same-directory live role identity.
    pub role_id: Uuid,
}
/// RoleMapping contract; administrative permissions are never accepted as scopes.
#[derive(Serialize, ToSchema)]
pub struct RoleMapping {
    /// Mapping identity.
    pub id: Uuid,
    /// Customer target; absent for group mappings.
    pub user_id: Option<Uuid>,
    /// Group target; absent for user mappings.
    pub group_id: Option<Uuid>,
    /// Referenced role.
    pub role_id: Uuid,
    /// Removal revision.
    pub revision: u64,
}
/// RoleMappingPage contract; administrative permissions are never accepted as scopes.
#[derive(Serialize, ToSchema)]
pub struct RoleMappingPage {
    /// Scoped mappings.
    pub items: Vec<RoleMapping>,
    /// Next UUID cursor when more may exist.
    pub next_cursor: Option<String>,
}
/// Projects only role metadata and stable scope IDs.
fn dto(v: DomainRole) -> Role {
    Role {
        id: *v.id.as_uuid(),
        identity_directory_id: *v.directory.as_uuid(),
        name: v.settings.name,
        enabled: v.settings.enabled,
        scope_ids: v
            .settings
            .scope_ids
            .into_iter()
            .map(|id| *id.as_uuid())
            .collect(),
        revision: v.revision,
    }
}
/// Projects exactly one typed subject selector.
fn mapping(v: DomainMapping) -> RoleMapping {
    let (user_id, group_id) = match v.subject {
        RoleSubject::User(id) => (Some(*id.as_uuid()), None),
        RoleSubject::Group(id) => (None, Some(*id.as_uuid())),
    };
    RoleMapping {
        id: *v.id.as_uuid(),
        user_id,
        group_id,
        role_id: *v.role.as_uuid(),
        revision: v.revision,
    }
}
/// Parses the common bounded UUID keyset.
fn page(input: PageQuery) -> Result<(u16, Option<IdentityId>), ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    Ok((limit, after))
}
/// Authorized create operation with scoped permission checks.
#[utoipa::path(post,operation_id="admin_role_create",path="/v1/admin/identity-directories/{identity_directory_id}/roles",params(("identity_directory_id"=Uuid,Path)),request_body=CreateRole,responses((status=200,description="Operation completed",body=Role),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateRole>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .create_role(
            actor,
            dir,
            RoleSettings {
                name: input.name,
                enabled: input.enabled,
                scope_ids: input
                    .scope_ids
                    .into_iter()
                    .map(IdentityId::from_uuid)
                    .collect(),
            },
        )
        .await?)))
}
/// Authorized read operation with scoped permission checks.
#[utoipa::path(get,operation_id="admin_role_read",path="/v1/admin/identity-directories/{identity_directory_id}/roles/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Role),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
    Ok(no_store(dto(state
        .store
        .read_role(actor, dir, IdentityId::from_uuid(id))
        .await?)))
}
/// Authorized list operation with scoped permission checks.
#[utoipa::path(get,operation_id="admin_role_list",path="/v1/admin/identity-directories/{identity_directory_id}/roles",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=RolePage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
        .list_roles(actor, dir, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(RolePage { items, next_cursor }))
}
/// Authorized update operation with scoped permission checks.
#[utoipa::path(patch,operation_id="admin_role_update",path="/v1/admin/identity-directories/{identity_directory_id}/roles/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=UpdateRole,responses((status=200,description="Operation completed",body=Role),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateRole>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .update_role(
            actor,
            dir,
            IdentityId::from_uuid(id),
            input.expected_revision,
            RoleSettings {
                name: input.name,
                enabled: input.enabled,
                scope_ids: input
                    .scope_ids
                    .into_iter()
                    .map(IdentityId::from_uuid)
                    .collect(),
            },
        )
        .await?)))
}
/// Authorized retire operation with scoped permission checks.
#[utoipa::path(delete,operation_id="admin_role_retire",path="/v1/admin/identity-directories/{identity_directory_id}/roles/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
        .retire_role(actor, dir, IdentityId::from_uuid(id), input.validate()?)
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Authorized users list operation with scoped permission checks.
#[utoipa::path(get,operation_id="admin_role_users_list",path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=RoleMappingPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn users_list(
    State(state): State<Arc<BusinessState>>,
    Path((directory, subject)): Path<(Uuid, Uuid)>,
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
        .role_mappings(
            actor,
            dir,
            RoleSubject::User(IdentityId::from_uuid(subject)),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(mapping)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(RoleMappingPage { items, next_cursor }))
}
/// Authorized users add operation with scoped permission checks.
#[utoipa::path(post,operation_id="admin_role_users_add",path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=CreateRoleMapping,responses((status=200,description="Operation completed",body=RoleMapping),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn users_add(
    State(state): State<Arc<BusinessState>>,
    Path((directory, subject)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateRoleMapping>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(mapping(
        state
            .store
            .add_role_mapping(
                actor,
                dir,
                RoleSubject::User(IdentityId::from_uuid(subject)),
                IdentityId::from_uuid(input.role_id),
            )
            .await?,
    )))
}
/// Authorized users remove operation with scoped permission checks.
#[utoipa::path(delete,operation_id="admin_role_users_remove",path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles/{id}",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn users_remove(
    State(state): State<Arc<BusinessState>>,
    Path((directory, subject, id)): Path<(Uuid, Uuid, Uuid)>,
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
        .remove_role_mapping(
            actor,
            dir,
            RoleSubject::User(IdentityId::from_uuid(subject)),
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Authorized groups list operation with scoped permission checks.
#[utoipa::path(get,operation_id="admin_role_groups_list",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles",params(("identity_directory_id"=Uuid,Path),("group_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=RoleMappingPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn groups_list(
    State(state): State<Arc<BusinessState>>,
    Path((directory, subject)): Path<(Uuid, Uuid)>,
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
        .role_mappings(
            actor,
            dir,
            RoleSubject::Group(IdentityId::from_uuid(subject)),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(mapping)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(RoleMappingPage { items, next_cursor }))
}
/// Authorized groups add operation with scoped permission checks.
#[utoipa::path(post,operation_id="admin_role_groups_add",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles",params(("identity_directory_id"=Uuid,Path),("group_id"=Uuid,Path)),request_body=CreateRoleMapping,responses((status=200,description="Operation completed",body=RoleMapping),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn groups_add(
    State(state): State<Arc<BusinessState>>,
    Path((directory, subject)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateRoleMapping>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(mapping(
        state
            .store
            .add_role_mapping(
                actor,
                dir,
                RoleSubject::Group(IdentityId::from_uuid(subject)),
                IdentityId::from_uuid(input.role_id),
            )
            .await?,
    )))
}
/// Authorized groups remove operation with scoped permission checks.
#[utoipa::path(delete,operation_id="admin_role_groups_remove",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles/{id}",params(("identity_directory_id"=Uuid,Path),("group_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn groups_remove(
    State(state): State<Arc<BusinessState>>,
    Path((directory, subject, id)): Path<(Uuid, Uuid, Uuid)>,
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
        .remove_role_mapping(
            actor,
            dir,
            RoleSubject::Group(IdentityId::from_uuid(subject)),
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Composes only implemented role and mapping operations.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/roles",
            get(list).post(create),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/roles/{id}",
            get(read).patch(update).delete(retire),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles",
            get(users_list).post(users_add),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles/{id}",
            delete(users_remove),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles",
            get(groups_list).post(groups_add),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles/{id}",
            delete(groups_remove),
        )
}
