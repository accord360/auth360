//! Administrator directory routes with explicit DTOs and injected application ports.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    directory_store::PgDirectoryStore,
    transport::{ApiError, ExpectedRevision, PageQuery, SafeJson},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
};
use customer_identity_application::administration::{
    DirectoryAdministration, DirectoryMutation, DirectoryReader,
};
use customer_identity_domain::directory::{
    DirectoryStatus, IdentityDirectory as DomainDirectory, SignupPolicy,
};
use identity_core_domain::identity::IdentityDirectoryId;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// Published directory metadata never embeds credentials or administrator grants.
#[derive(Serialize, ToSchema)]
pub struct IdentityDirectory {
    /// Immutable directory identifier.
    pub id: Uuid,
    /// Human-readable name.
    pub name: String,
    /// Immutable issuer URL.
    pub issuer: String,
    /// Active, disabled or retired.
    pub status: &'static str,
    /// Open, invite_only or closed.
    pub signup_policy: &'static str,
    /// Explicit customer self-service organization creation policy.
    pub allow_organization_creation: bool,
    /// Allow customers to connect services and explicitly delegate bounded agent access.
    pub allow_agent_delegation: bool,
    /// Current optimistic revision.
    pub revision: u64,
}
/// Creation accepts only a display name; scope and issuer are assigned server-side.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateIdentityDirectory {
    /// Nonblank display name, at most 200 characters.
    pub name: String,
}
/// Explicit mutable values; issuer and directory ID cannot be patched.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateIdentityDirectory {
    /// Revision previously observed by the administrator.
    pub expected_revision: u64,
    /// New nonblank name.
    pub name: String,
    /// New signup gate.
    #[schema(schema_with = crate::transport::signup_policy_schema)]
    pub signup_policy: String,
}
/// Settings update uses the same entity revision as lifecycle/name changes.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDirectorySettings {
    /// Current directory revision.
    pub expected_revision: u64,
    /// Supported enrollment policy; unsupported policy values fail closed.
    #[schema(schema_with = crate::transport::signup_policy_schema)]
    pub signup_policy: String,
    /// Optional self-service organization policy; omission preserves current behavior.
    pub allow_organization_creation: Option<bool>,
    /// Enable personal connected apps and bounded agent consent; disabled by default.
    pub allow_agent_delegation: Option<bool>,
}
/// Public registration settings without internal configuration or secrets.
#[derive(Serialize, ToSchema)]
pub struct DirectorySettings {
    /// Current enrollment gate.
    pub signup_policy: &'static str,
    /// Current directory revision.
    pub revision: u64,
    /// Whether authenticated customers may create organizations.
    pub allow_organization_creation: bool,
    /// Allow customers to connect services and explicitly delegate bounded agent access.
    pub allow_agent_delegation: bool,
}
/// Bounded page of directories the caller may read.
#[derive(Serialize, ToSchema)]
pub struct DirectoryPage {
    /// Only currently authorized directories.
    pub items: Vec<IdentityDirectory>,
    /// Keyset continuation when another page may exist.
    pub next_cursor: Option<String>,
}
/// Explicit supported policy mapping prevents permissive unknown-value fallback.
fn policy(value: &str) -> Result<SignupPolicy, ApiError> {
    match value {
        "open" => Ok(SignupPolicy::Open),
        "invite_only" => Ok(SignupPolicy::InviteOnly),
        "closed" => Ok(SignupPolicy::Closed),
        _ => Err(ApiError(StatusCode::BAD_REQUEST, "invalid_policy")),
    }
}
/// Maps validated domain data to an API-owned projection.
fn dto(value: DomainDirectory) -> IdentityDirectory {
    IdentityDirectory {
        id: *value.id().as_uuid(),
        name: value.name().into(),
        issuer: value.issuer().into(),
        status: match value.status() {
            DirectoryStatus::Active => "active",
            DirectoryStatus::Disabled => "disabled",
            DirectoryStatus::Retired => "retired",
        },
        signup_policy: match value.signup_policy() {
            SignupPolicy::Open => "open",
            SignupPolicy::InviteOnly => "invite_only",
            SignupPolicy::Closed => "closed",
        },
        revision: value.revision(),
        allow_organization_creation: value.allow_organization_creation(),
        allow_agent_delegation: value.allow_agent_delegation(),
    }
}
/// Constructs the focused adapter from already validated process state.
fn store(state: &BusinessState) -> PgDirectoryStore {
    PgDirectoryStore {
        identities: state.store.clone(),
        public_origin: state.public_origin.clone(),
    }
}
/// Creates an independent directory only for a current deployment owner.
#[utoipa::path(post,path="/v1/admin/identity-directories",request_body=CreateIdentityDirectory,responses((status=200,description="Operation completed",body=IdentityDirectory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateIdentityDirectory>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(store(&state)
        .create(actor, input.name)
        .await?)))
}
/// Lists only currently authorized directories with bounded keyset pagination.
#[utoipa::path(get,path="/v1/admin/identity-directories",params(PageQuery),responses((status=200,description="Operation completed",body=DirectoryPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityDirectoryId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let items = store(&state)
        .list(actor, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|d| d.id.to_string())
    } else {
        None
    };
    Ok(no_store(DirectoryPage { items, next_cursor }))
}
/// Reads one directory without exposing foreign-context existence.
#[utoipa::path(get,path="/v1/admin/identity-directories/{identity_directory_id}",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=IdentityDirectory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(store(&state)
        .read(actor, IdentityDirectoryId::from_uuid(id))
        .await?)))
}
/// Updates mutable directory values at exactly the expected revision.
#[utoipa::path(patch,path="/v1/admin/identity-directories/{identity_directory_id}",params(("identity_directory_id"=Uuid,Path)),request_body=UpdateIdentityDirectory,responses((status=200,description="Operation completed",body=IdentityDirectory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateIdentityDirectory>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(store(&state)
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(id),
            input.expected_revision,
            DirectoryMutation::Update {
                name: input.name,
                signup_policy: policy(&input.signup_policy)?,
            },
        )
        .await?)))
}
/// Reads the supported public directory settings.
#[utoipa::path(get,path="/v1/admin/identity-directories/{identity_directory_id}/settings",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=DirectorySettings),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn settings(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let directory = dto(store(&state)
        .read(actor, IdentityDirectoryId::from_uuid(id))
        .await?);
    Ok(no_store(DirectorySettings {
        signup_policy: directory.signup_policy,
        revision: directory.revision,
        allow_organization_creation: directory.allow_organization_creation,
        allow_agent_delegation: directory.allow_agent_delegation,
    }))
}
/// Changes settings without requiring an unrelated display-name update.
#[utoipa::path(put,path="/v1/admin/identity-directories/{identity_directory_id}/settings",params(("identity_directory_id"=Uuid,Path)),request_body=UpdateDirectorySettings,responses((status=200,description="Operation completed",body=DirectorySettings),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update_settings(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateDirectorySettings>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let directory = dto(store(&state)
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(id),
            input.expected_revision,
            DirectoryMutation::Settings {
                signup_policy: policy(&input.signup_policy)?,
                allow_organization_creation: input.allow_organization_creation,
                allow_agent_delegation: input.allow_agent_delegation,
            },
        )
        .await?);
    Ok(no_store(DirectorySettings {
        signup_policy: directory.signup_policy,
        revision: directory.revision,
        allow_organization_creation: directory.allow_organization_creation,
        allow_agent_delegation: directory.allow_agent_delegation,
    }))
}
/// Applies an explicit lifecycle action; terminal retirement cannot be reversed.
async fn transition(
    state: &BusinessState,
    id: Uuid,
    headers: HeaderMap,
    input: ExpectedRevision,
    status: DirectoryStatus,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(store(state)
        .mutate(
            actor,
            IdentityDirectoryId::from_uuid(id),
            input.validate()?,
            DirectoryMutation::Transition(status),
        )
        .await?)))
}

/// Explicit disable action with current authority and revision checks.
#[utoipa::path(post,path="/v1/admin/identity-directories/{identity_directory_id}/disable",params(("identity_directory_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=IdentityDirectory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn disable(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    transition(&state, id, headers, input, DirectoryStatus::Disabled).await
}

/// Explicit enable action with current authority and revision checks.
#[utoipa::path(post,path="/v1/admin/identity-directories/{identity_directory_id}/enable",params(("identity_directory_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=IdentityDirectory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn enable(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    transition(&state, id, headers, input, DirectoryStatus::Active).await
}

/// Explicit retire action with current authority and revision checks.
#[utoipa::path(post,path="/v1/admin/identity-directories/{identity_directory_id}/retire",params(("identity_directory_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=IdentityDirectory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn retire(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    transition(&state, id, headers, input, DirectoryStatus::Retired).await
}

/// Routes share the composed business state and bounded request middleware.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route("/v1/admin/identity-directories", get(list).post(create))
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}",
            get(read).patch(update),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/settings",
            get(settings).put(update_settings),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/disable",
            post(disable),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/enable",
            post(enable),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/retire",
            post(retire),
        )
}

use crate::transport::{SafePath as Path, SafeQuery as Query};
