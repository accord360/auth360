//! Shared organization transport contracts for distinct administrator/customer authority paths.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{
        ApiError, ExpectedRevision, PageQuery, SafeJson, SafePath as Path, SafeQuery as Query,
    },
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{delete, get, patch, post},
};
use customer_identity_application::organization::{
    OrganizationActor, OrganizationInvitations, OrganizationMutation, Organizations,
};
use customer_identity_domain::organization::OrganizationRole;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Safe organization metadata.
#[derive(Serialize, ToSchema)]
pub struct Organization {
    /// Directory-local identity.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Current online organization eligibility.
    pub enabled: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Safe membership metadata, including retained inactive membership.
#[derive(Serialize, ToSchema)]
pub struct OrganizationMember {
    /// Directory-local customer identity.
    pub user_id: Uuid,
    /// Owner, admin or member.
    pub role: &'static str,
    /// Whether membership grants current access.
    pub active: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Organization creation always assigns an eligible customer owner.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateOrganization {
    /// Nonblank display name, at most 200 characters.
    pub name: String,
    /// Required for administrator creation; self-service defaults to the caller.
    pub owner_id: Option<Uuid>,
}
/// Revision-bound metadata update.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrganization {
    /// Last observed organization revision.
    pub expected_revision: u64,
    /// New nonblank display name.
    pub name: String,
}
/// Membership updates never perform ownership transfer implicitly.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrganizationMember {
    /// Last observed membership revision.
    pub expected_revision: u64,
    /// Admin or member, subject to current caller authority.
    #[schema(schema_with = crate::transport::member_role_schema)]
    pub role: String,
}
/// Atomic transfer to an existing active eligible member.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferOwnership {
    /// Last observed organization revision.
    pub expected_revision: u64,
    /// Existing active member who becomes sole owner.
    pub new_owner_id: Uuid,
}
/// Bounded visible organizations.
#[derive(Serialize, ToSchema)]
pub struct OrganizationPage {
    /// Visible records only.
    pub items: Vec<Organization>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// Bounded organization memberships.
#[derive(Serialize, ToSchema)]
pub struct OrganizationMemberPage {
    /// Scoped members.
    pub items: Vec<OrganizationMember>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// Explicit safe organization projection.
fn dto(value: customer_identity_application::organization::Organization) -> Organization {
    Organization {
        id: *value.id.as_uuid(),
        name: value.name,
        enabled: value.enabled,
        revision: value.revision,
    }
}
/// Explicit safe membership projection.
fn member_dto(
    value: customer_identity_application::organization::OrganizationMember,
) -> OrganizationMember {
    OrganizationMember {
        user_id: *value.user.as_uuid(),
        role: value.role.as_str(),
        active: value.active,
        revision: value.revision,
    }
}
/// Route-selected identity plane; token contents never select administrator authority.
async fn actor<'a>(
    state: &BusinessState,
    token: &'a SessionToken,
    admin: bool,
) -> Result<OrganizationActor<'a>, ApiError> {
    Ok(if admin {
        OrganizationActor::Administrator(state.store.administrator_context(token).await?)
    } else {
        OrganizationActor::Customer(token)
    })
}
/// Validates bounded keyset pagination before persistence.
fn page(input: PageQuery) -> Result<(u16, Option<IdentityId>), ApiError> {
    let (limit, cursor) = input.validate()?;
    let cursor = cursor
        .map(|s| Uuid::parse_str(&s).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    Ok((limit, cursor))
}

/// Admin organization list with transactionally current authority.
#[utoipa::path(get,operation_id="organization_admin_list",path="/v1/admin/identity-directories/{identity_directory_id}/organizations",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=OrganizationPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let (limit, after) = page(input)?;
    let items: Vec<_> = state
        .store
        .organizations(actor, directory, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(OrganizationPage { items, next_cursor }))
}

/// Admin organization create with transactionally current authority.
#[utoipa::path(post,operation_id="organization_admin_create",path="/v1/admin/identity-directories/{identity_directory_id}/organizations",params(("identity_directory_id"=Uuid,Path)),request_body=CreateOrganization,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateOrganization>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .create_organization(
            actor,
            directory,
            input.name,
            input.owner_id.map(IdentityId::from_uuid),
        )
        .await?)))
}

/// Admin organization read with transactionally current authority.
#[utoipa::path(get,operation_id="organization_admin_read",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_read(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    Ok(no_store(dto(state
        .store
        .organization(actor, directory, organization)
        .await?)))
}

/// Admin organization update with transactionally current authority.
#[utoipa::path(patch,operation_id="organization_admin_update",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=UpdateOrganization,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateOrganization>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let revision = ExpectedRevision {
        expected_revision: input.expected_revision,
    }
    .validate()?;
    Ok(no_store(dto(state
        .store
        .mutate_organization(
            actor,
            directory,
            organization,
            revision,
            OrganizationMutation::Rename(input.name),
        )
        .await?)))
}

/// Admin organization members with transactionally current authority.
#[utoipa::path(get,operation_id="organization_admin_members",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=OrganizationMemberPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_members(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let (limit, after) = page(input)?;
    let items: Vec<_> = state
        .store
        .organization_members(actor, directory, organization, after, limit)
        .await?
        .into_iter()
        .map(member_dto)
        .collect();
    let next_cursor =
        (items.len() == limit as usize).then(|| items.last().unwrap().user_id.to_string());
    Ok(no_store(OrganizationMemberPage { items, next_cursor }))
}

/// Admin organization update member with transactionally current authority.
#[utoipa::path(patch,operation_id="organization_admin_update_member",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=UpdateOrganizationMember,responses((status=200,description="Operation completed",body=OrganizationMember),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_update_member(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization, user)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateOrganizationMember>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let user = IdentityId::from_uuid(user);
    let revision = ExpectedRevision {
        expected_revision: input.expected_revision,
    }
    .validate()?;
    let role = OrganizationRole::parse(&input.role)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_role"))?;
    Ok(no_store(member_dto(
        state
            .store
            .change_organization_member(actor, directory, organization, user, revision, Some(role))
            .await?,
    )))
}

/// Admin organization remove member with transactionally current authority.
#[utoipa::path(delete,operation_id="organization_admin_remove_member",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=OrganizationMember),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_remove_member(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization, user)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let user = IdentityId::from_uuid(user);
    Ok(no_store(member_dto(
        state
            .store
            .change_organization_member(
                actor,
                directory,
                organization,
                user,
                input.validate()?,
                None,
            )
            .await?,
    )))
}

/// Admin organization transfer with transactionally current authority.
#[utoipa::path(post,operation_id="organization_admin_transfer",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=TransferOwnership,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_transfer(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<TransferOwnership>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let revision = ExpectedRevision {
        expected_revision: input.expected_revision,
    }
    .validate()?;
    Ok(no_store(dto(state
        .store
        .transfer_organization(
            actor,
            directory,
            organization,
            revision,
            IdentityId::from_uuid(input.new_owner_id),
        )
        .await?)))
}

/// Admin organization disable with transactionally current authority.
#[utoipa::path(post,operation_id="organization_admin_disable",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_disable(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    Ok(no_store(dto(state
        .store
        .mutate_organization(
            actor,
            directory,
            organization,
            input.validate()?,
            OrganizationMutation::SetEnabled(false),
        )
        .await?)))
}

/// Admin organization enable with transactionally current authority.
#[utoipa::path(post,operation_id="organization_admin_enable",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_enable(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    Ok(no_store(dto(state
        .store
        .mutate_organization(
            actor,
            directory,
            organization,
            input.validate()?,
            OrganizationMutation::SetEnabled(true),
        )
        .await?)))
}

/// Customer organization list with transactionally current authority.
#[utoipa::path(get,operation_id="organization_customer_list",path="/v1/identity-directories/{identity_directory_id}/organizations",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=OrganizationPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let (limit, after) = page(input)?;
    let items: Vec<_> = state
        .store
        .organizations(actor, directory, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(OrganizationPage { items, next_cursor }))
}

/// Customer organization create with transactionally current authority.
#[utoipa::path(post,operation_id="organization_customer_create",path="/v1/identity-directories/{identity_directory_id}/organizations",params(("identity_directory_id"=Uuid,Path)),request_body=CreateOrganization,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateOrganization>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .create_organization(
            actor,
            directory,
            input.name,
            input.owner_id.map(IdentityId::from_uuid),
        )
        .await?)))
}

/// Customer organization read with transactionally current authority.
#[utoipa::path(get,operation_id="organization_customer_read",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_read(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    Ok(no_store(dto(state
        .store
        .organization(actor, directory, organization)
        .await?)))
}

/// Customer organization update with transactionally current authority.
#[utoipa::path(patch,operation_id="organization_customer_update",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=UpdateOrganization,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateOrganization>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let revision = ExpectedRevision {
        expected_revision: input.expected_revision,
    }
    .validate()?;
    Ok(no_store(dto(state
        .store
        .mutate_organization(
            actor,
            directory,
            organization,
            revision,
            OrganizationMutation::Rename(input.name),
        )
        .await?)))
}

/// Customer organization members with transactionally current authority.
#[utoipa::path(get,operation_id="organization_customer_members",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=OrganizationMemberPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_members(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let (limit, after) = page(input)?;
    let items: Vec<_> = state
        .store
        .organization_members(actor, directory, organization, after, limit)
        .await?
        .into_iter()
        .map(member_dto)
        .collect();
    let next_cursor =
        (items.len() == limit as usize).then(|| items.last().unwrap().user_id.to_string());
    Ok(no_store(OrganizationMemberPage { items, next_cursor }))
}

/// Customer organization update member with transactionally current authority.
#[utoipa::path(patch,operation_id="organization_customer_update_member",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=UpdateOrganizationMember,responses((status=200,description="Operation completed",body=OrganizationMember),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_update_member(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization, user)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateOrganizationMember>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let user = IdentityId::from_uuid(user);
    let revision = ExpectedRevision {
        expected_revision: input.expected_revision,
    }
    .validate()?;
    let role = OrganizationRole::parse(&input.role)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_role"))?;
    Ok(no_store(member_dto(
        state
            .store
            .change_organization_member(actor, directory, organization, user, revision, Some(role))
            .await?,
    )))
}

/// Customer organization remove member with transactionally current authority.
#[utoipa::path(delete,operation_id="organization_customer_remove_member",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=OrganizationMember),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_remove_member(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization, user)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let user = IdentityId::from_uuid(user);
    Ok(no_store(member_dto(
        state
            .store
            .change_organization_member(
                actor,
                directory,
                organization,
                user,
                input.validate()?,
                None,
            )
            .await?,
    )))
}

/// Customer organization transfer with transactionally current authority.
#[utoipa::path(post,operation_id="organization_customer_transfer",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=TransferOwnership,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_transfer(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<TransferOwnership>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let revision = ExpectedRevision {
        expected_revision: input.expected_revision,
    }
    .validate()?;
    Ok(no_store(dto(state
        .store
        .transfer_organization(
            actor,
            directory,
            organization,
            revision,
            IdentityId::from_uuid(input.new_owner_id),
        )
        .await?)))
}

/// Customer organization disable with transactionally current authority.
#[utoipa::path(post,operation_id="organization_customer_disable",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_disable(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    Ok(no_store(dto(state
        .store
        .mutate_organization(
            actor,
            directory,
            organization,
            input.validate()?,
            OrganizationMutation::SetEnabled(false),
        )
        .await?)))
}

/// Customer organization enable with transactionally current authority.
#[utoipa::path(post,operation_id="organization_customer_enable",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Organization),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or ownership conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_enable(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    Ok(no_store(dto(state
        .store
        .mutate_organization(
            actor,
            directory,
            organization,
            input.validate()?,
            OrganizationMutation::SetEnabled(true),
        )
        .await?)))
}

/// Shared route composition with distinct authority wrappers.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",post(admin_invite)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend",post(admin_resend)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",post(customer_invite)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend",post(customer_resend)).route("/v1/identity-directories/{identity_directory_id}/organizations/invitations/accept",post(accept_invitation)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations",get(admin_list)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations",post(admin_create)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}",get(admin_read)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}",patch(admin_update)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members",get(admin_members)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",patch(admin_update_member)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",delete(admin_remove_member)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership",post(admin_transfer)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable",post(admin_disable)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable",post(admin_enable)).route("/v1/identity-directories/{identity_directory_id}/organizations",get(customer_list)).route("/v1/identity-directories/{identity_directory_id}/organizations",post(customer_create)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}",get(customer_read)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}",patch(customer_update)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members",get(customer_members)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",patch(customer_update_member)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",delete(customer_remove_member)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership",post(customer_transfer)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable",post(customer_disable)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable",post(customer_enable))
}

/// Recipient and non-owner role for a delivered membership invitation.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteOrganizationMember {
    /// Verified email recipient who must authenticate before acceptance.
    pub identifier: String,
    /// Admin or member; ownership uses explicit transfer.
    #[schema(schema_with = crate::transport::member_role_schema)]
    pub role: String,
}
/// Safe receipt without the delivered bearer proof.
#[derive(Serialize, ToSchema)]
pub struct OrganizationInvitation {
    /// Scoped invitation identity.
    pub id: Uuid,
    /// Exclusive Unix expiry.
    pub expires_at_seconds: i64,
    /// Revision required for resend.
    pub revision: u64,
}
/// One-use proof received through email.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptOrganizationInvitation {
    /// Sensitive proof; never included in response metadata.
    pub token: String,
}
/// Explicit public receipt projection.
fn invitation_dto(
    value: customer_identity_application::organization::OrganizationInvitation,
) -> OrganizationInvitation {
    OrganizationInvitation {
        id: *value.id.as_uuid(),
        expires_at_seconds: value.expires_at_seconds,
        revision: value.revision,
    }
}

/// Admin membership invitation invite with current scoped authority.
#[utoipa::path(post,operation_id="organization_admin_invite",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=InviteOrganizationMember,responses((status=200,description="Invitation queued",body=OrganizationInvitation),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_invite(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<InviteOrganizationMember>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    Ok(no_store(invitation_dto(
        store
            .invite_organization_member(
                actor,
                directory,
                organization,
                input.identifier,
                OrganizationRole::parse(&input.role)
                    .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_role"))?,
            )
            .await?,
    )))
}

/// Admin membership invitation resend with current scoped authority.
#[utoipa::path(post,operation_id="organization_admin_resend",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),("invitation_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Invitation queued",body=OrganizationInvitation),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_resend(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization, invitation)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, true).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    Ok(no_store(invitation_dto(
        store
            .resend_organization_invitation(
                actor,
                directory,
                organization,
                IdentityId::from_uuid(invitation),
                input.validate()?,
            )
            .await?,
    )))
}

/// Customer membership invitation invite with current scoped authority.
#[utoipa::path(post,operation_id="organization_customer_invite",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),request_body=InviteOrganizationMember,responses((status=200,description="Invitation queued",body=OrganizationInvitation),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_invite(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<InviteOrganizationMember>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    Ok(no_store(invitation_dto(
        store
            .invite_organization_member(
                actor,
                directory,
                organization,
                input.identifier,
                OrganizationRole::parse(&input.role)
                    .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_role"))?,
            )
            .await?,
    )))
}

/// Customer membership invitation resend with current scoped authority.
#[utoipa::path(post,operation_id="organization_customer_resend",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),("invitation_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Invitation queued",body=OrganizationInvitation),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_resend(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization, invitation)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = actor(&state, &token, false).await?;
    let directory = IdentityDirectoryId::from_uuid(directory);
    let organization = IdentityId::from_uuid(organization);
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    Ok(no_store(invitation_dto(
        store
            .resend_organization_invitation(
                actor,
                directory,
                organization,
                IdentityId::from_uuid(invitation),
                input.validate()?,
            )
            .await?,
    )))
}

/// Consumes a membership invitation only for its authenticated verified recipient.
#[utoipa::path(post,operation_id="organization_accept_invitation",path="/v1/identity-directories/{identity_directory_id}/organizations/invitations/accept",params(("identity_directory_id"=Uuid,Path)),request_body=AcceptOrganizationInvitation,responses((status=200,description="Membership activated",body=OrganizationMember),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Recipient or inviter ineligible",body=crate::transport::ErrorBody),(status=409,description="Consumed or stale invitation",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn accept_invitation(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<AcceptOrganizationInvitation>,
) -> Result<Response, ApiError> {
    let session = bearer(&headers)?;
    let token = SessionToken::new(input.token)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_token"))?;
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    Ok(no_store(member_dto(
        store
            .accept_organization_invitation(
                IdentityDirectoryId::from_uuid(directory),
                &session,
                &token,
            )
            .await?,
    )))
}
