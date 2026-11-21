//! Minimal UI projections; API mutations independently enforce all policy.
use crate::transport::{PageQuery, SafeQuery as Query};
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, SafePath as Path},
};
use axum::{Router, extract::State, http::HeaderMap, response::Response, routing::get};
use customer_identity_application::presentation::{OrganizationPresentation, PresentationReader};
use identity_core_domain::identity::IdentityDirectoryId;
use identity_core_domain::identity::IdentityId;
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// One current directory permission projection.
#[derive(Serialize, ToSchema)]
pub struct OwnGrant {
    /// Exact directory.
    pub identity_directory_id: Uuid,
    /// Current permission names.
    pub permissions: Vec<String>,
}
/// Current administrator presentation context.
#[derive(Serialize, ToSchema)]
pub struct AdministratorView {
    /// Initial password rotation gate.
    pub must_rotate_credential: bool,
    /// Deployment owner flag after rotation.
    pub deployment_owner: bool,
    /// Own scoped grants, never mutation authority.
    pub grants: Vec<OwnGrant>,
}
/// Current own customer method availability.
#[derive(Serialize, ToSchema)]
pub struct CustomerSecurity {
    /// Active owned passkeys.
    pub passkey_count: u32,
    /// Unspent offline codes in the active kit; codes cannot be retrieved.
    pub remaining_recovery_codes: u32,
    /// Local password presence only.
    pub has_password: bool,
    /// Recent authentication must be renewed for protected changes.
    pub recent_authentication_required: bool,
}
/// Public eligible provider label.
#[derive(Serialize, ToSchema)]
pub struct ProviderOption {
    /// Public provider kind used for sign-in branding.
    pub kind: String,
    /// Provider selector.
    pub id: Uuid,
    /// Display label.
    pub name: String,
}
/// Public active directory options without private registration metadata.
#[derive(Serialize, ToSchema)]
pub struct AuthenticationOptions {
    /// Effective password authentication availability under current directory policy.
    pub passwords_allowed: bool,
    /// True only when current policy and operator configuration permit passkeys.
    pub passkeys_allowed: bool,
    /// Normal access requires a verified passkey assertion.
    pub passkey_required: bool,
    /// Display name.
    pub name: String,
    /// Current signup policy.
    pub signup_policy: String,
    /// Whether customers may create their own organizations.
    pub allow_organization_creation: bool,
    /// Eligible external options.
    pub providers: Vec<ProviderOption>,
}
/// Reads current safe administrator view data.
#[utoipa::path(get,operation_id="administrator_view",path="/v1/admin/me/authorization",responses((status=200,description="Current context",body=AdministratorView),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Unavailable directory",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn administrator_view(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let v = state.store.administrator_view(&bearer(&headers)?).await?;
    Ok(no_store(AdministratorView {
        must_rotate_credential: v.must_rotate,
        deployment_owner: v.owner,
        grants: v
            .grants
            .into_iter()
            .map(|(id, permissions)| OwnGrant {
                identity_directory_id: *id.as_uuid(),
                permissions,
            })
            .collect(),
    }))
}
/// Reads current safe customer security data.
#[utoipa::path(get,operation_id="customer_security",path="/v1/identity-directories/{identity_directory_id}/me/security",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Current context",body=CustomerSecurity),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Unavailable directory",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_security(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let v = state
        .store
        .customer_security(IdentityDirectoryId::from_uuid(id), &bearer(&headers)?)
        .await?;
    Ok(no_store(CustomerSecurity {
        passkey_count: v.passkey_count,
        remaining_recovery_codes: v.remaining_recovery_codes,
        has_password: v.has_password,
        recent_authentication_required: v.recent_authentication_required,
    }))
}
/// Reads current safe authentication options data.
#[utoipa::path(get,operation_id="authentication_options",path="/v1/identity-directories/{identity_directory_id}/auth/options",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Current context",body=AuthenticationOptions),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=404,description="Unavailable directory",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody))) ]
pub(crate) async fn authentication_options(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let v = state
        .store
        .authentication_options(IdentityDirectoryId::from_uuid(id))
        .await?;
    let eligible = state.federation.is_some();
    Ok(no_store(AuthenticationOptions {
        passwords_allowed: v.passwords_allowed,
        passkeys_allowed: v.passkeys_allowed && state.passkeys.is_some(),
        passkey_required: v.passkey_required,
        name: v.name,
        signup_policy: v.signup_policy,
        allow_organization_creation: v.allow_organization_creation,
        providers: if eligible {
            v.providers
                .into_iter()
                .map(|(id, name, kind)| ProviderOption {
                    kind,
                    id: *id.as_uuid(),
                    name,
                })
                .collect()
        } else {
            vec![]
        },
    }))
}
/// Mounts only explicit presentation reads.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/me",get(organization_role)).route("/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",get(organization_customer_invitations)).route("/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",get(organization_admin_invitations)).route("/v1/admin/me/authorization",get(administrator_view)).route("/v1/identity-directories/{identity_directory_id}/me/security",get(customer_security)).route("/v1/identity-directories/{identity_directory_id}/auth/options",get(authentication_options))
}

/// Current own organization authority, not a mutation capability.
#[derive(Serialize, ToSchema)]
pub struct OrganizationRoleView {
    /// Owner, admin or member.
    pub role: String,
}
/// Safe manager-visible invitation metadata.
#[derive(Serialize, ToSchema)]
pub struct InvitationView {
    /// Scoped selector.
    pub id: Uuid,
    /// Recipient email.
    pub recipient: String,
    /// Proposed role.
    pub role: String,
    /// Current resend revision.
    pub revision: u64,
    /// Exclusive expiry.
    pub expires_at_seconds: i64,
    /// Terminal acceptance flag.
    pub consumed: bool,
}
/// Bounded invitation page.
#[derive(Serialize, ToSchema)]
pub struct InvitationPage {
    /// Safe metadata only.
    pub items: Vec<InvitationView>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
/// Reads current authorized organization role.
#[utoipa::path(get,operation_id="organization_role",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/me",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path)),responses((status=200,description="Current projection",body=OrganizationRoleView),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn organization_role(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    Ok(no_store(OrganizationRoleView {
        role: state
            .store
            .own_organization_role(
                IdentityDirectoryId::from_uuid(directory),
                IdentityId::from_uuid(organization),
                &token,
            )
            .await?,
    }))
}
/// Reads current authorized organization customer invitations.
#[utoipa::path(get,operation_id="organization_customer_invitations",path="/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),PageQuery),responses((status=200,description="Current projection",body=InvitationPage),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn organization_customer_invitations(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = customer_identity_application::organization::OrganizationActor::Customer(&token);
    let (limit, after) = query.validate()?;
    let after = after
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(axum::http::StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let items: Vec<_> = state
        .store
        .organization_invitations(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(organization),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(|v| InvitationView {
            id: *v.id.as_uuid(),
            recipient: v.recipient,
            role: v.role,
            revision: v.revision,
            expires_at_seconds: v.expires_at_seconds,
            consumed: v.consumed,
        })
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(InvitationPage { items, next_cursor }))
}
/// Reads current authorized organization admin invitations.
#[utoipa::path(get,operation_id="organization_admin_invitations",path="/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",params(("identity_directory_id"=Uuid,Path),("organization_id"=Uuid,Path),PageQuery),responses((status=200,description="Current projection",body=InvitationPage),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn organization_admin_invitations(
    State(state): State<Arc<BusinessState>>,
    Path((directory, organization)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    let actor = customer_identity_application::organization::OrganizationActor::Administrator(
        state.store.administrator_context(&token).await?,
    );
    let (limit, after) = query.validate()?;
    let after = after
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(axum::http::StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let items: Vec<_> = state
        .store
        .organization_invitations(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(organization),
            after,
            limit,
        )
        .await?
        .into_iter()
        .map(|v| InvitationView {
            id: *v.id.as_uuid(),
            recipient: v.recipient,
            role: v.role,
            revision: v.revision,
            expires_at_seconds: v.expires_at_seconds,
            consumed: v.consumed,
        })
        .collect();
    let next_cursor = (items.len() == limit as usize).then(|| items.last().unwrap().id.to_string());
    Ok(no_store(InvitationPage { items, next_cursor }))
}
