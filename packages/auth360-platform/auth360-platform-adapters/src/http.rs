//! BFF-only platform transport. Browser cookies never authenticate this API directly.
use crate::authentication::{Authentication, Error, LoginComplete, LoginStart};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;

/// Shared runtime state with rotatable BFF credentials, separate from sessions.
pub struct StateData {
    /// Authentication adapter for the fixed issuer.
    pub authentication: Authentication,
    /// Platform-owned pool only.
    pub pool: PgPool,
    /// Current key followed by bounded prior keys.
    pub bff_keys: Vec<String>,
    /// Durable invitation use cases.
    pub invitations: crate::invitations::Invitations,
    /// Dedicated platform envelope for one-time handoff.
    pub envelope: identity_core_adapters::envelope::LocalSecretEnvelope,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct StartBody {
    return_path: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CompleteBody {
    state: String,
    binding: String,
    code: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct TeamBody {
    name: String,
}
/// Safe workspace projection; no product identities or secrets.
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct Workspace {
    id: Uuid,
    name: String,
    kind: String,
    role: String,
    revision: i64,
}
#[derive(Serialize, utoipa::ToSchema)]
struct Me {
    principal_id: Uuid,
    workspaces: Vec<Workspace>,
    next_cursor: Option<Uuid>,
}

#[derive(Serialize, utoipa::ToSchema)]
struct IdResponse {
    id: Uuid,
}
#[derive(Serialize, utoipa::ToSchema)]
struct InvitationAccepted {
    workspace_id: Uuid,
}
#[derive(Serialize, utoipa::ToSchema)]
struct Handoff {
    password: String,
}
#[derive(Serialize, utoipa::ToSchema)]
struct CatalogProduct {
    id: String,
    name: String,
    available: bool,
}
#[derive(Serialize, utoipa::ToSchema)]
struct Catalog {
    items: Vec<CatalogProduct>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct DeploymentPage {
    items: Vec<crate::deployments::Deployment>,
    next_cursor: Option<Uuid>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct SettingsResponse {
    members: Vec<Member>,
    next_member_cursor: Option<Uuid>,
    invitations: Vec<Invitation>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct AuditPage {
    items: Vec<AuditEvent>,
    next_cursor: Option<Uuid>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct ErrorBody {
    error: String,
}
struct Failure {
    status: StatusCode,
    reason: Option<&'static str>,
}
impl Failure {
    fn status(status: StatusCode) -> Self {
        Self {
            status,
            reason: None,
        }
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = self.status;
        let reason = self.reason;
        (
            status,
            Json(ErrorBody {
                error: reason
                    .unwrap_or(match status {
                        StatusCode::UNAUTHORIZED => "unauthenticated",
                        StatusCode::FORBIDDEN => "forbidden",
                        StatusCode::UNPROCESSABLE_ENTITY => "invalid_request",
                        StatusCode::NOT_FOUND => "not_found",
                        StatusCode::CONFLICT => "conflict",
                        StatusCode::TOO_MANY_REQUESTS => "quota_exceeded",
                        StatusCode::BAD_REQUEST
                        | StatusCode::PAYLOAD_TOO_LARGE
                        | StatusCode::UNSUPPORTED_MEDIA_TYPE => "invalid_request",
                        _ => "unavailable",
                    })
                    .into(),
            }),
        )
            .into_response()
    }
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::status(match error {
            Error::Unauthorized => StatusCode::UNAUTHORIZED,
            Error::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Error::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        })
    }
}
fn bff(state: &StateData, headers: &HeaderMap) -> Result<(), Failure> {
    let supplied = headers
        .get("x-auth360-bff-key")
        .and_then(|v| v.to_str().ok())
        .ok_or(Failure::status(StatusCode::UNAUTHORIZED))?;
    if supplied.len() > 256
        || !state
            .bff_keys
            .iter()
            .any(|key| bool::from(key.as_bytes().ct_eq(supplied.as_bytes())))
    {
        return Err(Failure::status(StatusCode::UNAUTHORIZED));
    }
    Ok(())
}
fn session(headers: &HeaderMap) -> Result<&str, Failure> {
    headers
        .get("x-auth360-session")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 4096)
        .ok_or(Failure::status(StatusCode::UNAUTHORIZED))
}
#[utoipa::path(post, path="/internal/auth/start", operation_id="platform_start", request_body=StartBody, responses((status=200,body=LoginStart,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[])))]
async fn start(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Json(body): Json<StartBody>,
) -> Result<Json<LoginStart>, Failure> {
    bff(&state, &headers)?;
    Ok(Json(state.authentication.start(&body.return_path).await?))
}
#[utoipa::path(post, path="/internal/auth/complete", operation_id="platform_complete", request_body=CompleteBody, responses((status=200,body=LoginComplete,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[])))]
async fn complete(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Json(body): Json<CompleteBody>,
) -> Result<Json<LoginComplete>, Failure> {
    bff(&state, &headers)?;
    Ok(Json(
        state
            .authentication
            .complete(&body.state, &body.binding, &body.code)
            .await?,
    ))
}
#[utoipa::path(post, path="/internal/auth/logout", operation_id="platform_logout", responses((status=204,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn logout(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    bff(&state, &headers)?;
    state.authentication.logout(session(&headers)?).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[utoipa::path(get, path="/v1/me", operation_id="platform_me", params(("after"=Option<Uuid>,Query)), responses((status=200,body=Me,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn me(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Query(page): Query<Page>,
) -> Result<Json<Me>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let mut workspaces:Vec<Workspace>=sqlx::query_as("SELECT w.id,w.name,w.kind,m.role,w.revision FROM platform_workspaces w JOIN platform_memberships m ON m.workspace_id=w.id WHERE m.principal_id=$1 AND ($2::uuid IS NULL OR w.id>$2) ORDER BY w.id LIMIT 101")
        .bind(principal.id).bind(page.after).fetch_all(&state.pool).await.map_err(|_|Failure::status(StatusCode::SERVICE_UNAVAILABLE))?;
    let next_cursor = if workspaces.len() > 100 {
        workspaces.truncate(100);
        workspaces.last().map(|w| w.id)
    } else {
        None
    };
    Ok(Json(Me {
        next_cursor,
        principal_id: principal.id,
        workspaces,
    }))
}
#[utoipa::path(get,path="/v1/workspaces/{workspace}",operation_id="platform_workspace",params(("workspace"=Uuid,Path)),responses((status=200,body=Workspace,description="Result"),(status=401,body=ErrorBody,description="Result"),(status=404,body=ErrorBody,description="Result"),(status=503,body=ErrorBody,description="Result")),security(("bff"=[],"session"=[])))]
async fn workspace(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Workspace>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let value=sqlx::query_as("SELECT w.id,w.name,w.kind,m.role,w.revision FROM platform_workspaces w JOIN platform_memberships m ON m.workspace_id=w.id WHERE m.principal_id=$1 AND w.id=$2").bind(principal.id).bind(id).fetch_optional(&state.pool).await.map_err(|_|Failure::status(StatusCode::SERVICE_UNAVAILABLE))?.ok_or(Failure::status(StatusCode::NOT_FOUND))?;
    Ok(Json(value))
}
#[utoipa::path(post, path="/v1/workspaces", operation_id="platform_create_team", request_body=TeamBody, responses((status=200,body=IdResponse,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn create_team(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Json(body): Json<TeamBody>,
) -> Result<Json<IdResponse>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let id = crate::workspaces::create_team(&state.pool, principal.id, &body.name)
        .await
        .map_err(|error| {
            Failure::status(match error {
                crate::workspaces::Error::Invalid => StatusCode::BAD_REQUEST,
                crate::workspaces::Error::NotFound => StatusCode::NOT_FOUND,
                crate::workspaces::Error::Forbidden => StatusCode::FORBIDDEN,
                crate::workspaces::Error::Quota => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })
        })?;
    Ok(Json(IdResponse { id }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<Uuid>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CommandBody {
    expected_revision: i64,
    #[serde(default)]
    confirm_retained_retirement: bool,
}
impl From<crate::deployments::Error> for Failure {
    fn from(error: crate::deployments::Error) -> Self {
        use crate::deployments::Error as E;
        let (status, reason) = match error {
            E::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            E::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            E::ProductUnavailable => (StatusCode::UNPROCESSABLE_ENTITY, "product_unavailable"),
            E::Invalid => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_request"),
            E::Conflict => (StatusCode::CONFLICT, "conflict"),
            E::Quota => (StatusCode::TOO_MANY_REQUESTS, "capacity_unavailable"),
            E::EntitlementLimit => (StatusCode::TOO_MANY_REQUESTS, "entitlement_limit_reached"),
            E::PolicyUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "policy_unavailable"),
            E::SponsorshipUnresolved => (StatusCode::SERVICE_UNAVAILABLE, "sponsorship_unresolved"),
            E::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        Self {
            status,
            reason: Some(reason),
        }
    }
}
#[utoipa::path(get, path="/v1/catalog", operation_id="platform_catalog", responses((status=200,body=Catalog,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn catalog(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
) -> Result<Json<Catalog>, Failure> {
    bff(&state, &headers)?;
    state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    Ok(Json(Catalog {
        items: vec![
            CatalogProduct {
                id: "customer-identity".into(),
                name: "Customer Identity".into(),
                available: true,
            },
            CatalogProduct {
                id: "workforce-identity".into(),
                name: "Workforce Identity".into(),
                available: false,
            },
        ],
    }))
}

#[utoipa::path(get, path="/v1/workspaces/{workspace}/deployments", operation_id="platform_deployments", params(("workspace" = Uuid, Path),("after" = Option<Uuid>, Query)), responses((status=200,body=DeploymentPage,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn deployments(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
    Query(page): Query<Page>,
) -> Result<Json<DeploymentPage>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let items = crate::deployments::list(&state.pool, workspace, principal.id, page.after).await?;
    let next_cursor = if items.len() == 50 {
        items.last().map(|item| item.id)
    } else {
        None
    };
    Ok(Json(DeploymentPage { items, next_cursor }))
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/deployments", operation_id="platform_create_deployment", request_body=crate::deployments::CreateDeployment, params(("workspace" = Uuid, Path)), responses((status=422,body=ErrorBody,description="Product unavailable"),(status=202,body=IdResponse,description="Completed"),(status=422,body=ErrorBody,description="Invalid fields or unavailable product"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn create_deployment(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
    Json(body): Json<crate::deployments::CreateDeployment>,
) -> Result<(StatusCode, Json<IdResponse>), Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let id = crate::deployments::create(&state.pool, workspace, principal.id, body).await?;
    Ok((StatusCode::ACCEPTED, Json(IdResponse { id })))
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/deployments/{deployment}/{command}", operation_id="platform_deployment_command", request_body=CommandBody, params(("workspace" = Uuid, Path),("deployment" = Uuid, Path),("command" = String, Path)), responses((status=204,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn deployment_command(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path((workspace, id, command)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<CommandBody>,
) -> Result<StatusCode, Failure> {
    use auth360_platform_domain::deployment::Command;
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let command = match command.as_str() {
        "start" => Command::Start,
        "stop" => Command::Stop,
        "retry" => Command::Retry,
        "retire" if body.confirm_retained_retirement => Command::Retire,
        _ => return Err(Failure::status(StatusCode::BAD_REQUEST)),
    };
    crate::deployments::command(
        &state.pool,
        workspace,
        principal.id,
        id,
        body.expected_revision,
        command,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/deployments/{deployment}/handoff", operation_id="platform_handoff", params(("workspace" = Uuid, Path),("deployment" = Uuid, Path)), responses((status=200,body=Handoff,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn handoff(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path((workspace, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Handoff>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let password =
        crate::deployments::reveal(&state.pool, &state.envelope, workspace, principal.id, id)
            .await?;
    Ok(Json(Handoff { password }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct InviteBody {
    email: String,
    role: String,
    expected_revision: i64,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct MemberBody {
    role: Option<String>,
    expected_revision: i64,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct RenameBody {
    name: String,
    expected_revision: i64,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct InvitationToken {
    token: String,
}
#[utoipa::path(post, path="/internal/invitations/preview", operation_id="platform_invitation_preview", request_body=InvitationToken, responses((status=200,body=crate::invitations::Preview,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn invitation_preview(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Json(body): Json<InvitationToken>,
) -> Result<Json<crate::invitations::Preview>, Failure> {
    bff(&state, &headers)?;
    let principal = state.authentication.recipient(session(&headers)?).await?;
    Ok(Json(
        state
            .invitations
            .preview(
                &body.token,
                principal
                    .verified_email
                    .as_deref()
                    .ok_or(Failure::status(StatusCode::FORBIDDEN))?,
            )
            .await?,
    ))
}
#[utoipa::path(post, path="/internal/invitations/accept", operation_id="platform_invitation_accept", request_body=InvitationToken, responses((status=200,body=InvitationAccepted,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn invitation_accept(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Json(body): Json<InvitationToken>,
) -> Result<Json<InvitationAccepted>, Failure> {
    bff(&state, &headers)?;
    let principal = state.authentication.recipient(session(&headers)?).await?;
    let id = state
        .invitations
        .accept(
            &body.token,
            principal
                .verified_email
                .as_deref()
                .ok_or(Failure::status(StatusCode::FORBIDDEN))?,
            principal.id,
        )
        .await?;
    Ok(Json(InvitationAccepted { workspace_id: id }))
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/invitations", operation_id="platform_invite", request_body=InviteBody, params(("workspace" = Uuid, Path)), responses((status=200,body=IdResponse,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn invite(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
    Json(body): Json<InviteBody>,
) -> Result<Json<IdResponse>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let role = auth360_platform_domain::Role::parse(&body.role)
        .ok_or(Failure::status(StatusCode::BAD_REQUEST))?;
    let id = state
        .invitations
        .create(
            workspace,
            principal.id,
            &body.email,
            role,
            body.expected_revision,
        )
        .await?;
    Ok(Json(IdResponse { id }))
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/invitations/{invitation}/revoke", operation_id="platform_revoke_invite", request_body=CommandBody, params(("workspace" = Uuid, Path),("invitation" = Uuid, Path)), responses((status=204,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn revoke_invite(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path((workspace, id)): Path<(Uuid, Uuid)>,
    Json(body): Json<CommandBody>,
) -> Result<StatusCode, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    state
        .invitations
        .revoke(workspace, principal.id, id, body.expected_revision)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
fn workspace_error(error: crate::workspaces::Error) -> Failure {
    Failure::status(match error {
        crate::workspaces::Error::NotFound => StatusCode::NOT_FOUND,
        crate::workspaces::Error::Forbidden => StatusCode::FORBIDDEN,
        crate::workspaces::Error::Conflict => StatusCode::CONFLICT,
        crate::workspaces::Error::Invalid => StatusCode::BAD_REQUEST,
        crate::workspaces::Error::Quota => StatusCode::TOO_MANY_REQUESTS,
        crate::workspaces::Error::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    })
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/members/{member}", operation_id="platform_change_member", request_body=MemberBody, params(("workspace" = Uuid, Path),("member" = Uuid, Path)), responses((status=204,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn change_member(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path((workspace, id)): Path<(Uuid, Uuid)>,
    Json(body): Json<MemberBody>,
) -> Result<StatusCode, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let role = body
        .role
        .as_deref()
        .map(|value| {
            auth360_platform_domain::Role::parse(value)
                .ok_or(Failure::status(StatusCode::BAD_REQUEST))
        })
        .transpose()?;
    crate::workspaces::change_member(
        &state.pool,
        principal.id,
        workspace,
        id,
        role,
        body.expected_revision,
    )
    .await
    .map_err(workspace_error)?;
    Ok(StatusCode::NO_CONTENT)
}
#[utoipa::path(post, path="/v1/workspaces/{workspace}/settings", operation_id="platform_rename_workspace", request_body=RenameBody, params(("workspace" = Uuid, Path)), responses((status=204,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn rename_workspace(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
    Json(body): Json<RenameBody>,
) -> Result<StatusCode, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    crate::workspaces::rename(
        &state.pool,
        workspace,
        principal.id,
        &body.name,
        body.expected_revision,
    )
    .await
    .map_err(workspace_error)?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct Member {
    principal_id: Uuid,
    display_name: String,
    role: String,
}
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct Invitation {
    id: Uuid,
    recipient_email: String,
    role: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}
#[utoipa::path(get, path="/v1/workspaces/{workspace}/settings", operation_id="platform_settings", params(("workspace" = Uuid, Path),("after"=Option<Uuid>,Query)), responses((status=200,body=SettingsResponse,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn settings(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
    Query(page): Query<Page>,
) -> Result<Json<SettingsResponse>, Failure> {
    use auth360_platform_domain::{Action, Role};
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| Failure::status(StatusCode::SERVICE_UNAVAILABLE))?;
    let role =
        crate::deployments::authorize(&mut tx, workspace, principal.id, Action::ReadStatus).await?;
    if !matches!(role, Role::Owner | Role::Admin) {
        return Err(Failure::status(StatusCode::FORBIDDEN));
    }
    let mut members:Vec<Member>=sqlx::query_as("SELECT m.principal_id,p.display_name,m.role FROM platform_memberships m JOIN platform_principals p ON p.id=m.principal_id WHERE m.workspace_id=$1 AND ($2::uuid IS NULL OR m.principal_id>$2) ORDER BY m.principal_id LIMIT 101").bind(workspace).bind(page.after).fetch_all(&mut *tx).await.map_err(|_|Failure::status(StatusCode::SERVICE_UNAVAILABLE))?;
    let invitations:Vec<Invitation>=sqlx::query_as("SELECT id,recipient_email,role,expires_at FROM platform_invitations WHERE workspace_id=$1 AND consumed_by IS NULL AND revoked_at IS NULL AND expires_at>now() ORDER BY id LIMIT 100").bind(workspace).fetch_all(&mut *tx).await.map_err(|_|Failure::status(StatusCode::SERVICE_UNAVAILABLE))?;
    let next_member_cursor = if members.len() > 100 {
        members.truncate(100);
        members.last().map(|m| m.principal_id)
    } else {
        None
    };
    Ok(Json(SettingsResponse {
        next_member_cursor,
        members,
        invitations,
    }))
}
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct AuditEvent {
    id: Uuid,
    actor_id: Uuid,
    action: String,
    resource_id: Uuid,
    created_at: chrono::DateTime<chrono::Utc>,
}
#[utoipa::path(get, path="/v1/workspaces/{workspace}/reports", operation_id="platform_reports", params(("workspace" = Uuid, Path),("after" = Option<Uuid>, Query)), responses((status=200,body=AuditPage,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")), security(("bff"=[],"session"=[])))]
async fn reports(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
    Query(page): Query<Page>,
) -> Result<Json<AuditPage>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| Failure::status(StatusCode::SERVICE_UNAVAILABLE))?;
    crate::deployments::authorize(
        &mut tx,
        workspace,
        principal.id,
        auth360_platform_domain::Action::ReadReports,
    )
    .await?;
    let items:Vec<AuditEvent>=sqlx::query_as("SELECT id,actor_id,action,resource_id,created_at FROM platform_audit WHERE workspace_id=$1 AND ($2::uuid IS NULL OR (created_at,id)<(SELECT created_at,id FROM platform_audit WHERE workspace_id=$1 AND id=$2)) ORDER BY created_at DESC,id DESC LIMIT 100").bind(workspace).bind(page.after).fetch_all(&mut *tx).await.map_err(|_|Failure::status(StatusCode::SERVICE_UNAVAILABLE))?;
    let next_cursor = if items.len() == 100 {
        items.last().map(|item| item.id)
    } else {
        None
    };
    Ok(Json(AuditPage { items, next_cursor }))
}
#[utoipa::path(get, path="/health/live", operation_id="platform_liveness", responses((status=200,body=String,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")))]
async fn liveness() -> &'static str {
    "alive"
}
#[utoipa::path(get, path="/health/ready", operation_id="platform_ready", responses((status=200,description="Completed"),(status=400,body=ErrorBody,description="Safe failure"),(status=401,body=ErrorBody,description="Safe failure"),(status=403,body=ErrorBody,description="Safe failure"),(status=404,body=ErrorBody,description="Safe failure"),(status=409,body=ErrorBody,description="Safe failure"),(status=413,body=ErrorBody,description="Safe failure"),(status=429,body=ErrorBody,description="Safe failure"),(status=503,body=ErrorBody,description="Safe failure")))]
async fn ready(State(state): State<Arc<StateData>>) -> StatusCode {
    match sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM platform_installation WHERE product='auth360-platform' AND schema_version=$1)").bind(crate::postgres::SCHEMA_VERSION).fetch_one(&state.pool).await { Ok(true)=>StatusCode::OK,_=>StatusCode::SERVICE_UNAVAILABLE }
}
async fn security(request: axum::extract::Request, next: Next) -> Response {
    let correlation = Uuid::new_v4();
    let request_id = correlation.to_string();
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".into());
    let method = match request.method().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    };
    let started = std::time::Instant::now();
    let mut response = tokio::time::timeout(std::time::Duration::from_secs(15), next.run(request))
        .await
        .unwrap_or_else(|_| Failure::status(StatusCode::SERVICE_UNAVAILABLE).into_response());
    if (response.status().is_client_error() || response.status().is_server_error())
        && !response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"application/json"))
    {
        let status = match response.status() {
            StatusCode::UNPROCESSABLE_ENTITY | StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                StatusCode::BAD_REQUEST
            }
            status => status,
        };
        response = Failure::status(status).into_response();
    }
    response
        .headers_mut()
        .insert("x-request-id", request_id.parse().unwrap());
    if !route.starts_with("/health/") {
        crate::telemetry::record(
            &route,
            correlation,
            !response.status().is_server_error(),
            started.elapsed(),
        );
        eprintln!(
            "platform_request request_id={request_id} method={method} route={route} status={} duration_ms={}",
            response.status().as_u16(),
            started.elapsed().as_millis()
        );
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}
/// Construct the authenticated platform slice; no lifecycle routes are advertised
/// until their durable worker and authorization adapters are implemented.
pub fn router(state: StateData) -> Result<Router, &'static str> {
    if state.bff_keys.is_empty()
        || state.bff_keys.len() > 3
        || state
            .bff_keys
            .iter()
            .any(|key| key.len() < 43 || key.len() > 256)
    {
        return Err("invalid BFF key configuration");
    }
    Ok(Router::new()
        .route("/health/live", get(liveness))
        .route("/health/ready", get(ready))
        .route("/internal/auth/start", post(start))
        .route("/internal/auth/complete", post(complete))
        .route("/internal/auth/logout", post(logout))
        .route("/v1/me", get(me))
        .route(
            "/v1/workspaces/{workspace}/deployments/{deployment}",
            get(configuration),
        )
        .route("/v1/catalog", get(catalog))
        .route("/v1/workspaces/{workspace}/entitlements", get(entitlements))
        .route(
            "/v1/workspaces/{workspace}/provisioning-context",
            get(provisioning_context),
        )
        .route("/v1/workspaces/{workspace}", get(workspace))
        .route("/internal/invitations/preview", post(invitation_preview))
        .route("/internal/invitations/accept", post(invitation_accept))
        .route(
            "/v1/workspaces/{workspace}/settings",
            get(settings).post(rename_workspace),
        )
        .route(
            "/v1/workspaces/{workspace}/members/{member}",
            post(change_member),
        )
        .route("/v1/workspaces/{workspace}/invitations", post(invite))
        .route(
            "/v1/workspaces/{workspace}/invitations/{invitation}/revoke",
            post(revoke_invite),
        )
        .route("/v1/workspaces/{workspace}/reports", get(reports))
        .route(
            "/v1/workspaces/{workspace}/deployments",
            get(deployments).post(create_deployment),
        )
        .route(
            "/v1/workspaces/{workspace}/deployments/{deployment}/handoff",
            post(handoff),
        )
        .route(
            "/v1/workspaces/{workspace}/deployments/{deployment}/{command}",
            post(deployment_command),
        )
        .route("/v1/workspaces", post(create_team))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn(security))
        .with_state(Arc::new(state)))
}

#[utoipa::path(get,path="/v1/workspaces/{workspace}/deployments/{deployment}",operation_id="platform_configuration",params(("workspace"=Uuid,Path),("deployment"=Uuid,Path)),responses((status=200,body=crate::deployments::Configuration,description="Sanitized configuration"),(status=401,body=ErrorBody,description="Unauthenticated"),(status=403,body=ErrorBody,description="Forbidden"),(status=503,body=ErrorBody,description="Unavailable")),security(("bff"=[],"session"=[])))]
async fn configuration(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path((workspace, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<crate::deployments::Configuration>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    Ok(Json(
        crate::deployments::configuration(&state.pool, workspace, principal.id, id).await?,
    ))
}

#[utoipa::path(get,path="/v1/workspaces/{workspace}/provisioning-context",operation_id="platform_provisioning_context",params(("workspace"=Uuid,Path)),responses((status=200,body=crate::runtime::ProvisioningContext,description="Trusted presentation"),(status=401,body=ErrorBody,description="Unauthenticated"),(status=404,body=ErrorBody,description="Not found"),(status=503,body=ErrorBody,description="Unavailable")),security(("bff"=[],"session"=[])))]
async fn provisioning_context(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
) -> Result<Json<crate::runtime::ProvisioningContext>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    Ok(Json(
        crate::runtime::presentation(&state.pool, workspace, principal.id).await?,
    ))
}

#[utoipa::path(get,path="/v1/workspaces/{workspace}/entitlements",operation_id="platform_entitlements",params(("workspace"=Uuid,Path)),responses((status=200,body=crate::entitlements::Summary,description="Account allowance snapshot"),(status=401,body=ErrorBody,description="Unauthenticated"),(status=404,body=ErrorBody,description="Not found"),(status=503,body=ErrorBody,description="Policy unavailable")),security(("bff"=[],"session"=[])))]
async fn entitlements(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Path(workspace): Path<Uuid>,
) -> Result<Json<crate::entitlements::Summary>, Failure> {
    bff(&state, &headers)?;
    let principal = state
        .authentication
        .authenticate(session(&headers)?)
        .await?;
    Ok(Json(
        crate::entitlements::summary(&state.pool, workspace, principal.id).await?,
    ))
}

struct SecuritySchemes;
impl utoipa::Modify for SecuritySchemes {
    fn modify(&self, document: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
        if let Some(components) = document.components.as_mut() {
            components.add_security_scheme(
                "bff",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("x-auth360-bff-key"))),
            );
            components.add_security_scheme(
                "session",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("x-auth360-session"))),
            );
        }
    }
}
#[derive(utoipa::OpenApi)]
#[openapi(info(title="Auth360 platform API",version="0.1.0",description="Independent platform boundary. All business operations require the trusted BFF and current platform session; product credentials grant no platform authority."),paths(entitlements,provisioning_context,configuration,start,complete,logout,me,workspace,create_team,catalog,deployments,create_deployment,deployment_command,handoff,invitation_preview,invitation_accept,invite,revoke_invite,change_member,rename_workspace,settings,reports,ready,liveness),modifiers(&SecuritySchemes))]
struct ApiDocument;
/// Deterministic platform-only API contract, independent of product inventories.
pub fn openapi() -> utoipa::openapi::OpenApi {
    <ApiDocument as utoipa::OpenApi>::openapi()
}
