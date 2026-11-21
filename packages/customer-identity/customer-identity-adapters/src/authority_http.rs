//! Client access assignment and bounded effective-authority preview HTTP contracts.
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
use customer_identity_application::authority::{
    AuthorityPreview, ClientAssignment as DomainAssignment, ClientAssignments,
};
use customer_identity_domain::role::RoleSubject;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
/// Preview always identifies one exact client; its scopes use bounded UUID pagination.
#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in=Query)]
pub struct AuthorityQuery {
    /// Exact same-directory client.
    pub client_id: Uuid,
    /// Requested scope page size, 1–100, default 50.
    pub limit: Option<u16>,
    /// Last observed scope UUID, not a security snapshot.
    pub cursor: Option<String>,
}
/// CreateClientAssignment safe metadata contract.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateClientAssignment {
    /// Same-directory user or group ID selected by the route.
    pub subject_id: Uuid,
}
/// ClientAssignment safe metadata contract.
#[derive(Serialize, ToSchema)]
pub struct ClientAssignment {
    /// Stable assignment identity.
    pub id: Uuid,
    /// Owning client.
    pub client_id: Uuid,
    /// Customer target, absent for a group.
    pub user_id: Option<Uuid>,
    /// Group target, absent for a user.
    pub group_id: Option<Uuid>,
    /// Optimistic removal revision.
    pub revision: u64,
}
/// ClientAssignmentPage safe metadata contract.
#[derive(Serialize, ToSchema)]
pub struct ClientAssignmentPage {
    /// Authorized assignment records.
    pub items: Vec<ClientAssignment>,
    /// Next UUID cursor when more may exist.
    pub next_cursor: Option<String>,
}
/// AuthorityScope safe metadata contract.
#[derive(Serialize, ToSchema)]
pub struct AuthorityScope {
    /// Stable scope identity.
    pub id: Uuid,
    /// Stable resource identity.
    pub resource_server_id: Uuid,
    /// Exact current resource audience.
    pub audience: String,
    /// Resource-qualified scope name.
    pub name: String,
    /// Also client-allowed and current access gates pass.
    pub permitted: bool,
}
/// EffectiveAuthority safe metadata contract.
#[derive(Serialize, ToSchema)]
pub struct EffectiveAuthority {
    /// Directory, user and client are all currently eligible.
    pub eligible: bool,
    /// Direct or active group assignment exists.
    pub assigned: bool,
    /// Deduplicated active role identities.
    pub role_ids: Vec<Uuid>,
    /// Bounded user entitlement page with separate client permission flags.
    pub scopes: Vec<AuthorityScope>,
    /// Next scope UUID page; subsequent reads re-resolve current state.
    pub next_cursor: Option<String>,
}
/// Projects typed targets without granting scope authority.
fn dto(v: DomainAssignment) -> ClientAssignment {
    let (user_id, group_id) = match v.subject {
        RoleSubject::User(id) => (Some(*id.as_uuid()), None),
        RoleSubject::Group(id) => (None, Some(*id.as_uuid())),
    };
    ClientAssignment {
        id: *v.id.as_uuid(),
        client_id: *v.client.as_uuid(),
        user_id,
        group_id,
        revision: v.revision,
    }
}
/// Validates the common bounded UUID cursor.
fn page(input: PageQuery) -> Result<(u16, Option<IdentityId>), ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    Ok((limit, after))
}
/// Authorized users list operation, independent of consent or issued tokens.
#[utoipa::path(get,operation_id="admin_assignment_users_list",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=ClientAssignmentPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn users_list(
    State(state): State<Arc<BusinessState>>,
    Path((directory, client)): Path<(Uuid, Uuid)>,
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
        .assignments(
            actor,
            dir,
            IdentityId::from_uuid(client),
            false,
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
    Ok(no_store(ClientAssignmentPage { items, next_cursor }))
}
/// Authorized users add operation, independent of consent or issued tokens.
#[utoipa::path(post,operation_id="admin_assignment_users_add",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path)),request_body=CreateClientAssignment,responses((status=200,description="Operation completed",body=ClientAssignment),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn users_add(
    State(state): State<Arc<BusinessState>>,
    Path((directory, client)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateClientAssignment>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .add_assignment(
            actor,
            dir,
            IdentityId::from_uuid(client),
            RoleSubject::User(IdentityId::from_uuid(input.subject_id)),
        )
        .await?)))
}
/// Authorized users remove operation, independent of consent or issued tokens.
#[utoipa::path(delete,operation_id="admin_assignment_users_remove",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users/{id}",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn users_remove(
    State(state): State<Arc<BusinessState>>,
    Path((directory, client, id)): Path<(Uuid, Uuid, Uuid)>,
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
        .remove_assignment(
            actor,
            dir,
            IdentityId::from_uuid(client),
            false,
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Authorized groups list operation, independent of consent or issued tokens.
#[utoipa::path(get,operation_id="admin_assignment_groups_list",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=ClientAssignmentPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn groups_list(
    State(state): State<Arc<BusinessState>>,
    Path((directory, client)): Path<(Uuid, Uuid)>,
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
        .assignments(
            actor,
            dir,
            IdentityId::from_uuid(client),
            true,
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
    Ok(no_store(ClientAssignmentPage { items, next_cursor }))
}
/// Authorized groups add operation, independent of consent or issued tokens.
#[utoipa::path(post,operation_id="admin_assignment_groups_add",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path)),request_body=CreateClientAssignment,responses((status=200,description="Operation completed",body=ClientAssignment),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn groups_add(
    State(state): State<Arc<BusinessState>>,
    Path((directory, client)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateClientAssignment>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .add_assignment(
            actor,
            dir,
            IdentityId::from_uuid(client),
            RoleSubject::Group(IdentityId::from_uuid(input.subject_id)),
        )
        .await?)))
}
/// Authorized groups remove operation, independent of consent or issued tokens.
#[utoipa::path(delete,operation_id="admin_assignment_groups_remove",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups/{id}",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn groups_remove(
    State(state): State<Arc<BusinessState>>,
    Path((directory, client, id)): Path<(Uuid, Uuid, Uuid)>,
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
        .remove_assignment(
            actor,
            dir,
            IdentityId::from_uuid(client),
            true,
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Authorized preview operation, independent of consent or issued tokens.
#[utoipa::path(get,operation_id="admin_assignment_preview",path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/effective-authority",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path),AuthorityQuery),responses((status=200,description="Operation completed",body=EffectiveAuthority),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or dependency conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn preview(
    State(state): State<Arc<BusinessState>>,
    Path((directory, user)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(input): Query<AuthorityQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let (limit, after) = page(PageQuery {
        limit: input.limit,
        cursor: input.cursor,
    })?;
    let value = state
        .store
        .preview_authority(
            actor,
            dir,
            IdentityId::from_uuid(user),
            IdentityId::from_uuid(input.client_id),
        )
        .await?;
    let permitted: std::collections::HashSet<_> = value.permitted.iter().map(|s| s.id).collect();
    let mut scopes = value
        .entitled
        .into_iter()
        .filter(|s| after.is_none_or(|id| s.id.as_uuid() > id.as_uuid()))
        .take(limit as usize + 1)
        .map(|s| AuthorityScope {
            id: *s.id.as_uuid(),
            resource_server_id: *s.resource.as_uuid(),
            audience: s.audience,
            name: s.name,
            permitted: permitted.contains(&s.id),
        })
        .collect::<Vec<_>>();
    let more = scopes.len() > limit as usize;
    scopes.truncate(limit as usize);
    let next_cursor = if more {
        scopes.last().map(|s| s.id.to_string())
    } else {
        None
    };
    Ok(no_store(EffectiveAuthority {
        eligible: value.eligible,
        assigned: value.assigned,
        role_ids: value.roles.into_iter().map(|id| *id.as_uuid()).collect(),
        scopes,
        next_cursor,
    }))
}
/// Composes assignment administration and current-state preview.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users",get(users_list).post(users_add)).route("/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users/{id}",delete(users_remove)).route("/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups",get(groups_list).post(groups_add)).route("/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups/{id}",delete(groups_remove)).route("/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/effective-authority",get(preview))
}
