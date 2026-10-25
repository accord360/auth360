//! Client registration contracts with one-time secret responses.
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
use customer_identity_application::client::{
    Client as DomainClient, ClientAdministration, ClientSecrets,
};
use customer_identity_domain::client::{ClientAuthentication, ClientSettings};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Explicit supported token endpoint authentication methods.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    /// Public client with no shared secret.
    None,
    /// Confidential client using HTTP Basic authentication.
    ClientSecretBasic,
}
/// Application admission independent from resource scope authority.
#[derive(Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Admission {
    /// Direct or group assignment is required.
    #[default]
    AssignedOnly,
    /// Active verified directory members may use an OIDC-only client.
    VerifiedDirectoryMembers,
}
impl Admission {
    /// Maps explicit wire policy to framework-independent domain policy.
    fn domain(self) -> customer_identity_domain::client::ClientAdmission {
        match self {
            Self::AssignedOnly => customer_identity_domain::client::ClientAdmission::AssignedOnly,
            Self::VerifiedDirectoryMembers => {
                customer_identity_domain::client::ClientAdmission::VerifiedDirectoryMembers
            }
        }
    }
}
/// CreateClient API contract.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateClient {
    /// Admission policy; omitted requests retain assigned-only compatibility.
    #[serde(default)]
    pub admission: Admission,
    /// Bounded display name.
    pub name: String,
    /// Online eligibility.
    pub enabled: bool,
    /// Supported authentication policy.
    pub token_endpoint_auth_method: Authentication,
    /// Interactive grant enabled.
    pub authorization_code: bool,
    /// Rotating refresh grant enabled.
    pub refresh_token: bool,
    /// Machine grant enabled.
    pub client_credentials: bool,
    /// Must always be true.
    pub require_pkce: bool,
    /// Require proof of possession at issuance.
    pub require_dpop: bool,
    /// Require one explicit organization and current membership for interactive grants.
    #[serde(default)]
    pub require_organization: bool,
    /// Exact redirect registrations, at most 20.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout destinations, at most 20.
    pub post_logout_redirect_uris: Vec<String>,
    /// Intrinsic OIDC scopes; requires openid when nonempty.
    #[schema(schema_with = crate::transport::oidc_scopes_schema)]
    pub oidc_scopes: Vec<String>,
    /// At most 100 unique same-directory resource scope IDs.
    pub scope_ids: Vec<Uuid>,
}
/// UpdateClient API contract.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateClient {
    /// Admission policy; omitted requests retain assigned-only compatibility.
    #[serde(default)]
    pub admission: Admission,
    /// Last observed revision.
    pub expected_revision: u64,
    /// Bounded display name.
    pub name: String,
    /// Online eligibility.
    pub enabled: bool,
    /// Supported authentication policy.
    pub token_endpoint_auth_method: Authentication,
    /// Interactive grant enabled.
    pub authorization_code: bool,
    /// Rotating refresh grant enabled.
    pub refresh_token: bool,
    /// Machine grant enabled.
    pub client_credentials: bool,
    /// Must always be true.
    pub require_pkce: bool,
    /// Require proof of possession at issuance.
    pub require_dpop: bool,
    /// Require one explicit organization and current membership for interactive grants.
    #[serde(default)]
    pub require_organization: bool,
    /// Exact redirect registrations, at most 20.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout destinations, at most 20.
    pub post_logout_redirect_uris: Vec<String>,
    /// Intrinsic OIDC scopes; requires openid when nonempty.
    #[schema(schema_with = crate::transport::oidc_scopes_schema)]
    pub oidc_scopes: Vec<String>,
    /// At most 100 unique same-directory resource scope IDs.
    pub scope_ids: Vec<Uuid>,
}
/// Client API contract.
#[derive(Serialize, ToSchema)]
pub struct Client {
    /// Admission policy; omitted requests retain assigned-only compatibility.
    #[serde(default)]
    pub admission: Admission,
    /// Stable protocol client identifier.
    pub id: Uuid,
    /// Immutable directory owner.
    pub identity_directory_id: Uuid,
    /// Public or confidential, derived from authentication.
    pub client_type: &'static str,
    /// Bounded display name.
    pub name: String,
    /// Online eligibility.
    pub enabled: bool,
    /// Supported authentication policy.
    pub token_endpoint_auth_method: Authentication,
    /// Interactive grant enabled.
    pub authorization_code: bool,
    /// Rotating refresh grant enabled.
    pub refresh_token: bool,
    /// Machine grant enabled.
    pub client_credentials: bool,
    /// Must always be true.
    pub require_pkce: bool,
    /// Require proof of possession at issuance.
    pub require_dpop: bool,
    /// Require one explicit organization and current membership for interactive grants.
    #[serde(default)]
    pub require_organization: bool,
    /// Exact redirect registrations, at most 20.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout destinations, at most 20.
    pub post_logout_redirect_uris: Vec<String>,
    /// Intrinsic OIDC scopes; requires openid when nonempty.
    #[schema(schema_with = crate::transport::oidc_scopes_schema)]
    pub oidc_scopes: Vec<String>,
    /// At most 100 unique same-directory resource scope IDs.
    pub scope_ids: Vec<Uuid>,
    /// Only credential existence is disclosed.
    pub has_secret: bool,
    /// Current registration revision.
    pub revision: u64,
}
/// ClientPage API contract.
#[derive(Serialize, ToSchema)]
pub struct ClientPage {
    /// Authorized client metadata.
    pub items: Vec<Client>,
    /// Next UUID cursor when more may exist.
    pub next_cursor: Option<String>,
}
/// ClientSecretIssued API contract.
#[derive(Serialize, ToSchema)]
pub struct ClientSecretIssued {
    /// Updated registration metadata.
    pub client: Client,
    /// One-time secret; absent from all subsequent reads.
    pub client_secret: String,
}
impl CreateClient {
    /// Converts transport values without introducing infrastructure into the domain.
    fn settings(self) -> ClientSettings {
        ClientSettings {
            admission: self.admission.domain(),
            name: self.name,
            enabled: self.enabled,
            authentication: match self.token_endpoint_auth_method {
                Authentication::None => ClientAuthentication::None,
                Authentication::ClientSecretBasic => ClientAuthentication::ClientSecretBasic,
            },
            authorization_code: self.authorization_code,
            refresh_token: self.refresh_token,
            client_credentials: self.client_credentials,
            require_pkce: self.require_pkce,
            require_dpop: self.require_dpop,
            require_organization: self.require_organization,
            redirect_uris: self.redirect_uris,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            oidc_scopes: self.oidc_scopes,
            scope_ids: self
                .scope_ids
                .into_iter()
                .map(IdentityId::from_uuid)
                .collect(),
        }
    }
}
impl UpdateClient {
    /// Converts transport values without introducing infrastructure into the domain.
    fn settings(self) -> ClientSettings {
        ClientSettings {
            admission: self.admission.domain(),
            name: self.name,
            enabled: self.enabled,
            authentication: match self.token_endpoint_auth_method {
                Authentication::None => ClientAuthentication::None,
                Authentication::ClientSecretBasic => ClientAuthentication::ClientSecretBasic,
            },
            authorization_code: self.authorization_code,
            refresh_token: self.refresh_token,
            client_credentials: self.client_credentials,
            require_pkce: self.require_pkce,
            require_dpop: self.require_dpop,
            require_organization: self.require_organization,
            redirect_uris: self.redirect_uris,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            oidc_scopes: self.oidc_scopes,
            scope_ids: self
                .scope_ids
                .into_iter()
                .map(IdentityId::from_uuid)
                .collect(),
        }
    }
}
/// Projects metadata without selecting or exposing persisted verifier material.
fn dto(value: DomainClient) -> Client {
    let v = value.settings;
    Client {
        admission: match v.admission {
            customer_identity_domain::client::ClientAdmission::AssignedOnly => {
                Admission::AssignedOnly
            }
            customer_identity_domain::client::ClientAdmission::VerifiedDirectoryMembers => {
                Admission::VerifiedDirectoryMembers
            }
        },
        id: *value.id.as_uuid(),
        identity_directory_id: *value.directory.as_uuid(),
        client_type: if v.authentication == ClientAuthentication::None {
            "public"
        } else {
            "confidential"
        },
        token_endpoint_auth_method: match v.authentication {
            ClientAuthentication::None => Authentication::None,
            ClientAuthentication::ClientSecretBasic => Authentication::ClientSecretBasic,
        },
        name: v.name,
        enabled: v.enabled,
        authorization_code: v.authorization_code,
        refresh_token: v.refresh_token,
        client_credentials: v.client_credentials,
        require_pkce: v.require_pkce,
        require_dpop: v.require_dpop,
        require_organization: v.require_organization,
        redirect_uris: v.redirect_uris,
        post_logout_redirect_uris: v.post_logout_redirect_uris,
        oidc_scopes: v.oidc_scopes,
        scope_ids: v.scope_ids.into_iter().map(|v| *v.as_uuid()).collect(),
        has_secret: value.has_secret,
        revision: value.revision,
    }
}
/// Authorized create operation with current revision and permission checks.
#[utoipa::path(post,operation_id="admin_client_create",path="/v1/admin/identity-directories/{identity_directory_id}/clients",params(("identity_directory_id"=Uuid,Path)),request_body=CreateClient,responses((status=200,description="Operation completed",body=Client),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or policy conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CreateClient>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(state
        .store
        .create_client(actor, dir, input.settings())
        .await?)))
}
/// Authorized read operation with current revision and permission checks.
#[utoipa::path(get,operation_id="admin_client_read",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Client),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or policy conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
        .read_client(actor, dir, IdentityId::from_uuid(id))
        .await?)))
}
/// Authorized list operation with current revision and permission checks.
#[utoipa::path(get,operation_id="admin_client_list",path="/v1/admin/identity-directories/{identity_directory_id}/clients",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=ClientPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or policy conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let items = state
        .store
        .list_clients(actor, dir, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect::<Vec<_>>();
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(ClientPage { items, next_cursor }))
}
/// Authorized update operation with current revision and permission checks.
#[utoipa::path(patch,operation_id="admin_client_update",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=UpdateClient,responses((status=200,description="Operation completed",body=Client),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or policy conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateClient>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let revision = input.expected_revision;
    Ok(no_store(dto(state
        .store
        .update_client(
            actor,
            dir,
            IdentityId::from_uuid(id),
            revision,
            input.settings(),
        )
        .await?)))
}
/// Authorized retire operation with current revision and permission checks.
#[utoipa::path(delete,operation_id="admin_client_retire",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{id}",params(("identity_directory_id"=Uuid,Path),("id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or policy conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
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
        .retire_client(actor, dir, IdentityId::from_uuid(id), input.validate()?)
        .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Authorized secret operation with current revision and permission checks.
#[utoipa::path(post,operation_id="admin_client_secret",path="/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/secret",params(("identity_directory_id"=Uuid,Path),("client_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=ClientSecretIssued),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or policy conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn secret(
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
    let issued = state
        .store
        .rotate_client_secret(actor, dir, IdentityId::from_uuid(id), input.validate()?)
        .await?;
    Ok(no_store(ClientSecretIssued {
        client: dto(issued.client),
        client_secret: issued.secret.expose_secret().into(),
    }))
}
/// Composes only registration and explicit secret rotation routes.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/clients",
            get(list).post(create),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/clients/{id}",
            get(read).patch(update).delete(retire),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/secret",
            post(secret),
        )
}
