//! Management-plane administrator contracts and narrow application-port dispatch.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{
        ApiError, Completed, ExpectedRevision, PageQuery, SafeJson, SafePath as Path,
        SafeQuery as Query, trusted_source,
    },
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{delete, get, post, put},
};
use customer_identity_application::{
    administrator::{AdministratorChallenges, Administrators, SetGrant},
    enrollment::enroll_password,
};
use identity_core_application::{
    authentication::input::{AttemptSource, LoginIdentifier},
    ports::authentication::{AttemptError, AttemptLimiter},
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use utoipa::ToSchema;
use uuid::Uuid;
/// Non-secret management identity metadata.
#[derive(Serialize, ToSchema)]
pub struct Administrator {
    /// Management identity.
    pub id: Uuid,
    /// Normalized login email.
    pub identifier: String,
    /// Display profile.
    pub display_name: String,
    /// Pending, active or suspended.
    pub status: String,
    /// Optimistic revision.
    pub revision: u64,
}
/// Explicit grant metadata, never customer OAuth scopes.
#[derive(Serialize, ToSchema)]
pub struct AdministratorGrant {
    /// Grant selector.
    pub id: Uuid,
    /// Exact directory; absent for deployment ownership.
    pub identity_directory_id: Option<Uuid>,
    /// Explicit owner authority.
    pub deployment_owner: bool,
    /// Closed vocabulary of administrative permissions.
    #[schema(schema_with = crate::transport::permissions_schema)]
    pub permissions: Vec<String>,
    /// Optimistic revision.
    pub revision: u64,
}
/// Bounded administrator page.
#[derive(Serialize, ToSchema)]
pub struct AdministratorPage {
    /// Visible identities.
    pub items: Vec<Administrator>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// Bounded visible delegation page.
#[derive(Serialize, ToSchema)]
pub struct GrantPage {
    /// Currently delegable grants only.
    pub items: Vec<AdministratorGrant>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// Explicit revision-bound delegation request.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetAdministratorGrant {
    /// Zero creates a grant; replacement requires its current revision.
    pub expected_revision: u64,
    /// Exact directory, absent only for ownership.
    pub identity_directory_id: Option<Uuid>,
    /// Explicit deployment-wide ownership.
    pub deployment_owner: bool,
    /// Explicit permission subset, empty for ownership.
    #[schema(schema_with = crate::transport::permissions_schema)]
    pub permissions: Vec<String>,
}
/// Recipient-owned administrator invitation.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteAdministrator {
    /// Recipient email.
    pub identifier: String,
    /// Bounded display name.
    pub display_name: String,
}
/// Safe delivery receipt.
#[derive(Serialize, ToSchema)]
pub struct AdministratorInvitation {
    /// Challenge selector; no bearer proof.
    pub id: Uuid,
    /// Pending management identity.
    pub administrator_id: Uuid,
    /// Exclusive Unix expiry.
    pub expires_at_seconds: i64,
}
/// Safe application-to-transport projection.
fn dto(v: customer_identity_application::administrator::Administrator) -> Administrator {
    Administrator {
        id: *v.id.as_uuid(),
        identifier: v.identifier,
        display_name: v.display_name,
        status: v.status,
        revision: v.revision,
    }
}
/// Safe grant projection.
fn grant_dto(v: customer_identity_application::administrator::Grant) -> AdministratorGrant {
    AdministratorGrant {
        id: *v.id.as_uuid(),
        identity_directory_id: v.directory.map(|d| *d.as_uuid()),
        deployment_owner: v.deployment_owner,
        permissions: v.permissions,
        revision: v.revision,
    }
}
/// Validates UUID keyset pagination.
fn page(v: PageQuery) -> Result<(u16, Option<IdentityId>), ApiError> {
    let (limit, cursor) = v.validate()?;
    Ok((
        limit,
        cursor
            .map(|s| Uuid::parse_str(&s).map(IdentityId::from_uuid))
            .transpose()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?,
    ))
}
/// Limits public management challenges before lookup or expensive hashing.
async fn limit(
    state: &BusinessState,
    peer: SocketAddr,
    headers: &HeaderMap,
    identifier: &str,
) -> Result<(), ApiError> {
    if headers.get_all("x-forwarded-for").iter().count() > 1 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"));
    }
    let forwarded = headers
        .get("x-forwarded-for")
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"))?;
    let source = trusted_source(peer.ip(), forwarded, &state.trusted_proxies)?;
    let source = AttemptSource::new(source.to_string())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let identifier = LoginIdentifier::new(identifier.to_owned())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    state
        .store
        .consume(IdentityScope::Management, &identifier, &source)
        .await
        .map_err(|e| match e {
            AttemptError::Denied => ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            AttemptError::Unavailable => ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        })
}

/// List with current management authority and bounded inputs.
#[utoipa::path(get,operation_id="administrator_list",path="/v1/admin/administrators",params(PageQuery),responses((status=200,description="Completed",body=AdministratorPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let (limit, after) = page(input)?;
    let items: Vec<_> = state
        .store
        .administrators(actor, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(AdministratorPage { items, next_cursor }))
}

/// Read with current management authority and bounded inputs.
#[utoipa::path(get,operation_id="administrator_read",path="/v1/admin/administrators/{administrator_id}",params(("administrator_id"=Uuid,Path)),responses((status=200,description="Completed",body=Administrator),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    Ok(no_store(dto(state
        .store
        .administrator(actor, IdentityId::from_uuid(id))
        .await?)))
}

/// Suspend with current management authority and bounded inputs.
#[utoipa::path(post,operation_id="administrator_suspend",path="/v1/admin/administrators/{administrator_id}/suspend",params(("administrator_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=Administrator),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn suspend(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    Ok(no_store(dto(state
        .store
        .administrator_status(actor, IdentityId::from_uuid(id), input.validate()?, false)
        .await?)))
}

/// Reactivate with current management authority and bounded inputs.
#[utoipa::path(post,operation_id="administrator_reactivate",path="/v1/admin/administrators/{administrator_id}/reactivate",params(("administrator_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=Administrator),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn reactivate(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    Ok(no_store(dto(state
        .store
        .administrator_status(actor, IdentityId::from_uuid(id), input.validate()?, true)
        .await?)))
}

/// Grants with current management authority and bounded inputs.
#[utoipa::path(get,operation_id="administrator_grants",path="/v1/admin/administrators/{administrator_id}/grants",params(("administrator_id"=Uuid,Path),PageQuery),responses((status=200,description="Completed",body=GrantPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn grants(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let (limit, after) = page(input)?;
    let items: Vec<_> = state
        .store
        .administrator_grants(actor, IdentityId::from_uuid(id), after, limit)
        .await?
        .into_iter()
        .map(grant_dto)
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(GrantPage { items, next_cursor }))
}

/// Set grant with current management authority and bounded inputs.
#[utoipa::path(put,operation_id="administrator_set_grant",path="/v1/admin/administrators/{administrator_id}/grants/{grant_id}",params(("administrator_id"=Uuid,Path),("grant_id"=Uuid,Path)),request_body=SetAdministratorGrant,responses((status=200,description="Completed",body=AdministratorGrant),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn set_grant(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((administrator, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<SetAdministratorGrant>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    Ok(no_store(grant_dto(
        state
            .store
            .set_administrator_grant(
                actor,
                SetGrant {
                    administrator: IdentityId::from_uuid(administrator),
                    id: IdentityId::from_uuid(id),
                    expected_revision: input.expected_revision,
                    directory: input
                        .identity_directory_id
                        .map(IdentityDirectoryId::from_uuid),
                    deployment_owner: input.deployment_owner,
                    permissions: input.permissions,
                },
            )
            .await?,
    )))
}

/// Remove grant with current management authority and bounded inputs.
#[utoipa::path(delete,operation_id="administrator_remove_grant",path="/v1/admin/administrators/{administrator_id}/grants/{grant_id}",params(("administrator_id"=Uuid,Path),("grant_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn remove_grant(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((administrator, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    state
        .store
        .remove_administrator_grant(
            actor,
            IdentityId::from_uuid(administrator),
            IdentityId::from_uuid(id),
            input.validate()?,
        )
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Invite with current management authority and bounded inputs.
#[utoipa::path(post,operation_id="administrator_invite",path="/v1/admin/administrators/invitations",request_body=InviteAdministrator,responses((status=200,description="Completed",body=AdministratorInvitation),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn invite(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<InviteAdministrator>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = state.store.administrator_context(&token).await?;
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    let v = store
        .invite_administrator(actor, input.identifier, input.display_name)
        .await?;
    Ok(no_store(AdministratorInvitation {
        id: *v.id.as_uuid(),
        administrator_id: *v.administrator.as_uuid(),
        expires_at_seconds: v.expires_at_seconds,
    }))
}

/// Recovery with current management authority and bounded inputs.
#[utoipa::path(post,operation_id="administrator_recovery",path="/v1/admin/auth/recovery",request_body=crate::enrollment_http::RecoveryStart,responses((status=200,description="Completed",body=crate::enrollment_http::Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn recovery(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    SafeJson(input): SafeJson<crate::enrollment_http::RecoveryStart>,
) -> Result<Response, ApiError> {
    limit(&state, peer, &headers, &input.identifier).await?;
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    store.recover_administrator(input.identifier).await?;
    Ok(no_store(crate::enrollment_http::Accepted {
        status: "accepted",
    }))
}

/// Accept invitation with current management authority and bounded inputs.
#[utoipa::path(post,operation_id="administrator_accept_invitation",path="/v1/admin/auth/invitations/accept",request_body=crate::enrollment_http::AcceptInvitation,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn accept_invitation(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    SafeJson(input): SafeJson<crate::enrollment_http::AcceptInvitation>,
) -> Result<Response, ApiError> {
    let selector = input
        .token
        .split_once('.')
        .and_then(|(id, _)| Uuid::parse_str(id).ok())
        .unwrap_or(Uuid::nil())
        .to_string();
    limit(&state, peer, &headers, &selector).await?;
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    let password = enroll_password(state.passwords.as_ref(), input.password).await?;
    let token = SessionToken::new(input.token)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_token"))?;
    store
        .complete_administrator_challenge(&token, true, password)
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Complete recovery with current management authority and bounded inputs.
#[utoipa::path(post,operation_id="administrator_complete_recovery",path="/v1/admin/auth/recovery/complete",request_body=crate::enrollment_http::RecoveryComplete,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Conflict",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn complete_recovery(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    SafeJson(input): SafeJson<crate::enrollment_http::RecoveryComplete>,
) -> Result<Response, ApiError> {
    let selector = input
        .token
        .split_once('.')
        .and_then(|(id, _)| Uuid::parse_str(id).ok())
        .unwrap_or(Uuid::nil())
        .to_string();
    limit(&state, peer, &headers, &selector).await?;
    let store = state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))?;
    let password = enroll_password(state.passwords.as_ref(), input.new_password).await?;
    let token = SessionToken::new(input.token)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_token"))?;
    store
        .complete_administrator_challenge(&token, false, password)
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Mounts management-only administrator routes.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route("/v1/admin/administrators", get(list))
        .route("/v1/admin/administrators/{administrator_id}", get(read))
        .route(
            "/v1/admin/administrators/{administrator_id}/suspend",
            post(suspend),
        )
        .route(
            "/v1/admin/administrators/{administrator_id}/reactivate",
            post(reactivate),
        )
        .route(
            "/v1/admin/administrators/{administrator_id}/grants",
            get(grants),
        )
        .route(
            "/v1/admin/administrators/{administrator_id}/grants/{grant_id}",
            put(set_grant),
        )
        .route(
            "/v1/admin/administrators/{administrator_id}/grants/{grant_id}",
            delete(remove_grant),
        )
        .route("/v1/admin/administrators/invitations", post(invite))
        .route("/v1/admin/auth/recovery", post(recovery))
        .route("/v1/admin/auth/invitations/accept", post(accept_invitation))
        .route("/v1/admin/auth/recovery/complete", post(complete_recovery))
}
