//! Directory-local group and membership HTTP contracts.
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
use customer_identity_application::group::{
    Group as DomainGroup, GroupAdministration, GroupMembers, GroupMembership as DomainMembership,
};
use customer_identity_domain::group::GroupStatus;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// Group metadata does not imply application assignment or granted scopes.
#[derive(Serialize, ToSchema)]
pub struct Group {
    /// Directory-local group ID.
    pub id: Uuid,
    /// Immutable owning directory.
    pub identity_directory_id: Uuid,
    /// Display name.
    pub name: String,
    /// Active or disabled; retired groups are absent from ordinary reads.
    pub status: &'static str,
    /// Optimistic revision.
    pub revision: u64,
}
/// New group input cannot choose identity or owning scope.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGroup {
    /// Nonblank bounded group name.
    pub name: String,
}
/// Supported editable lifecycle values; retirement uses DELETE.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupState {
    /// Permits currently eligible memberships to participate.
    Active,
    /// Retains memberships without eligibility.
    Disabled,
}
/// Revision-bound explicit group update.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroup {
    /// Last observed group revision.
    pub expected_revision: u64,
    /// New group name.
    pub name: String,
    /// Explicit editable lifecycle value.
    pub status: GroupState,
}
/// Bounded directory-local group page.
#[derive(Serialize, ToSchema)]
pub struct GroupPage {
    /// Authorized groups.
    pub items: Vec<Group>,
    /// Next UUID keyset, when another page may exist.
    pub next_cursor: Option<String>,
}
/// Current membership metadata; eligibility is not an effective-authority grant.
#[derive(Serialize, ToSchema)]
pub struct GroupMembership {
    /// Stable membership identifier.
    pub id: Uuid,
    /// Owning group identifier.
    pub group_id: Uuid,
    /// Directory-local customer identifier.
    pub user_id: Uuid,
    /// False after explicit membership removal.
    pub active: bool,
    /// Requires active membership, group, user and directory.
    pub eligible: bool,
    /// Optimistic revision for removal or reactivation.
    pub revision: u64,
}
/// Addition never accepts foreign directory ownership or arbitrary entitlement fields.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupMembership {
    /// Same-directory active customer.
    pub user_id: Uuid,
    /// Required only to reactivate an existing removed membership.
    pub expected_revision: Option<u64>,
}
/// Includes inactive membership history with current eligibility.
#[derive(Serialize, ToSchema)]
pub struct GroupMembershipPage {
    /// Scoped membership metadata.
    pub items: Vec<GroupMembership>,
    /// Next keyset continuation when another page may exist.
    pub next_cursor: Option<String>,
}
/// Maps only safe group state.
fn dto(value: DomainGroup) -> Group {
    Group {
        id: *value.id.as_uuid(),
        identity_directory_id: *value.directory.as_uuid(),
        name: value.name,
        status: value.status.as_str(),
        revision: value.revision,
    }
}
/// Maps membership state without projecting roles or client permissions.
fn membership(value: DomainMembership) -> GroupMembership {
    GroupMembership {
        id: *value.id.as_uuid(),
        group_id: *value.group.as_uuid(),
        user_id: *value.user.as_uuid(),
        active: value.active,
        eligible: value.eligible,
        revision: value.revision,
    }
}
/// Enforces common pagination bounds and a UUID keyset format.
fn page(input: PageQuery) -> Result<(u16, Option<IdentityId>), ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    Ok((limit, after))
}
/// Creates a group and audit event with current groups.write authority.
#[utoipa::path(post,operation_id="admin_group_create",path="/v1/admin/identity-directories/{identity_directory_id}/groups",params(("identity_directory_id"=Uuid,Path)),request_body=CreateGroup,responses((status=200,description="Operation completed",body=Group),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateGroup>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(state
        .store
        .create_group(actor, IdentityDirectoryId::from_uuid(directory), input.name)
        .await?)))
}
/// Reads one exact-directory group after current authorization.
#[utoipa::path(get,operation_id="admin_group_read",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Group),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(state
        .store
        .read_group(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
        )
        .await?)))
}
/// Lists only directory-local groups with bounded keyset pagination.
#[utoipa::path(get,operation_id="admin_group_list",path="/v1/admin/identity-directories/{identity_directory_id}/groups",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=GroupPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let (limit, after) = page(input)?;
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let items = state
        .store
        .list_groups(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(dto)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(GroupPage { items, next_cursor }))
}
/// Changes only mutable group state at the expected revision.
#[utoipa::path(patch,operation_id="admin_group_update",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=UpdateGroup,responses((status=200,description="Operation completed",body=Group),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateGroup>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let status = match input.status {
        GroupState::Active => GroupStatus::Active,
        GroupState::Disabled => GroupStatus::Disabled,
    };
    Ok(no_store(dto(state
        .store
        .update_group(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            input.expected_revision,
            input.name,
            status,
        )
        .await?)))
}
/// Logically retires a group while preserving historical membership identities.
#[utoipa::path(delete,operation_id="admin_group_retire",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
    state
        .store
        .retire_group(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Lists current and removed memberships with current eligibility.
#[utoipa::path(get,operation_id="admin_group_members",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members",params(("identity_directory_id"=Uuid,Path),("group_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=GroupMembershipPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn members(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let (limit, after) = page(input)?;
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let items = state
        .store
        .members(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(membership)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(GroupMembershipPage { items, next_cursor }))
}
/// Adds an eligible customer or revision-checks an explicitly reactivated membership.
#[utoipa::path(post,operation_id="admin_group_add_member",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members",params(("identity_directory_id"=Uuid,Path),("group_id"=Uuid,Path)),request_body=CreateGroupMembership,responses((status=200,description="Operation completed",body=GroupMembership),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn add_member(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateGroupMembership>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(membership(
        state
            .store
            .add_member(
                actor,
                IdentityDirectoryId::from_uuid(directory),
                IdentityId::from_uuid(id),
                IdentityId::from_uuid(input.user_id),
                input.expected_revision,
            )
            .await?,
    )))
}
/// Removes only the addressed membership at the expected revision.
#[utoipa::path(delete,operation_id="admin_group_remove_member",path="/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members/{id}",params(("identity_directory_id"=Uuid,Path),("group_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn remove_member(
    State(state): State<Arc<BusinessState>>,
    Path((directory, group, id)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    state
        .store
        .remove_member(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(group),
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Composes only implemented scoped group operations.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/groups",
            get(list).post(create),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/groups/{id}",
            get(read).patch(update).delete(retire),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members",
            get(members).post(add_member),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members/{id}",
            delete(remove_member),
        )
}
