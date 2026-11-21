//! Explicit administrator customer routes; credentials and verification are never patchable.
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
    routing::{get, post},
};
use customer_identity_application::customer::{
    Customer as Account, CustomerAdministration, CustomerMutation,
};
use customer_identity_domain::customer::CustomerStatus;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// Safe administrative account metadata.
#[derive(Serialize, ToSchema)]
pub struct Customer {
    /// Directory-local subject identifier.
    pub id: Uuid,
    /// Immutable owning directory.
    pub identity_directory_id: Uuid,
    /// Editable profile name.
    pub display_name: String,
    /// Canonical login identifier.
    pub identifier: String,
    /// Whether ownership verification completed.
    pub verified: bool,
    /// Pending, active or suspended.
    pub status: &'static str,
    /// Current optimistic revision.
    pub revision: u64,
}
/// Creation reserves an unverified identity and does not set a password.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateCustomer {
    /// Login lookup value, normalized with trim/lowercase.
    pub identifier: String,
    /// Nonblank profile name, bounded to 200 characters.
    pub display_name: String,
}
/// Ownership and identifier verification cannot be patched.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCustomer {
    /// Last observed account revision.
    pub expected_revision: u64,
    /// New display-only profile.
    pub display_name: String,
}
/// Bounded customer page scoped to exactly one directory.
#[derive(Serialize, ToSchema)]
pub struct CustomerPage {
    /// Authorized account projections.
    pub items: Vec<Customer>,
    /// Continuation when another page may exist.
    pub next_cursor: Option<String>,
}
/// All-session revocation is revision-bound to the customer account.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeSessions {
    /// Last observed customer revision.
    pub expected_revision: u64,
}
/// Maps only safe account metadata to the public contract.
fn dto(value: Account) -> Customer {
    Customer {
        id: *value.id.as_uuid(),
        identity_directory_id: *value.directory.as_uuid(),
        display_name: value.display_name,
        identifier: value.identifier,
        verified: value.verified,
        status: match value.status {
            CustomerStatus::Pending => "pending",
            CustomerStatus::Active => "active",
            CustomerStatus::Suspended => "suspended",
        },
        revision: value.revision,
    }
}
/// Creates only a pending account under current users.write authority.
#[utoipa::path(operation_id="admin_customer_create",post,path="/v1/admin/identity-directories/{identity_directory_id}/users",params(("identity_directory_id"=Uuid,Path)),request_body=CreateCustomer,responses((status=200,description="Operation completed",body=Customer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateCustomer>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(state
        .store
        .create(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            input.identifier,
            input.display_name,
        )
        .await?)))
}
/// Lists directory-local accounts with bounded UUID pagination.
#[utoipa::path(operation_id="admin_customer_list",get,path="/v1/admin/identity-directories/{identity_directory_id}/users",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=CustomerPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let items = state
        .store
        .list(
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
    Ok(no_store(CustomerPage { items, next_cursor }))
}
/// Reads only after checking current exact-directory authority.
#[utoipa::path(operation_id="admin_customer_read",get,path="/v1/admin/identity-directories/{identity_directory_id}/users/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Customer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
        .read(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
        )
        .await?)))
}
/// Applies update with atomic authority, revision and audit checks.
#[utoipa::path(operation_id="admin_customer_update",patch,path="/v1/admin/identity-directories/{identity_directory_id}/users/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=UpdateCustomer,responses((status=200,description="Operation completed",body=Customer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateCustomer>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            input.expected_revision,
            CustomerMutation::Rename(input.display_name),
        )
        .await?;
    Ok(no_store(dto(result)))
}
/// Applies suspend with atomic authority, revision and audit checks.
#[utoipa::path(operation_id="admin_customer_suspend",post,path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/suspend",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Customer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn suspend(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            input.expected_revision,
            CustomerMutation::Suspend,
        )
        .await?;
    Ok(no_store(dto(result)))
}
/// Applies reactivate with atomic authority, revision and audit checks.
#[utoipa::path(operation_id="admin_customer_reactivate",post,path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/reactivate",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Customer),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn reactivate(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            input.expected_revision,
            CustomerMutation::Reactivate,
        )
        .await?;
    Ok(no_store(dto(result)))
}
/// Applies revoke sessions with atomic authority, revision and audit checks.
#[utoipa::path(operation_id="admin_customer_revoke_sessions",post,path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/sessions/revoke",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=RevokeSessions,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn revoke_sessions(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<RevokeSessions>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = state
        .store
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
            input.expected_revision,
            CustomerMutation::RevokeSessions,
        )
        .await?;
    let _ = result;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Registers only implemented account administration operations.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
.route("/v1/admin/identity-directories/{identity_directory_id}/users",get(list).post(create))
.route("/v1/admin/identity-directories/{identity_directory_id}/users/{id}",get(read).patch(update))
.route("/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/suspend",post(suspend))
.route("/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/reactivate",post(reactivate))
.route("/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/sessions/revoke",post(revoke_sessions))
}
