//! Hosted UI boundary: explicit opaque proofs, trusted origin and server-held request context.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, SafeJson, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use customer_identity_application::{
    interaction::{
        AuthenticationEligibility, BeginAuthorization, BrowserInteractions, ConsentDecision,
        InteractionProof,
    },
    protocol::ProtocolError,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
/// Standard authorization request with only supported response mode and PKCE method.
#[derive(Deserialize, ToSchema, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeQuery {
    /// Must be code.
    pub response_type: String,
    /// Registered client.
    pub client_id: Uuid,
    /// Explicit organization context for an organization-bound client.
    pub organization_id: Option<Uuid>,
    /// Exact registered provider-broker audience for a provider authorization.
    pub resource: Option<String>,
    /// Space-separated exact provider scopes; distinct from login scopes.
    pub provider_scope: Option<String>,
    /// Registered connected-app selector for a provider request.
    pub connector_id: Option<Uuid>,
    /// Exact registered destination.
    pub redirect_uri: String,
    /// Requested API and intrinsic scopes.
    pub scope: String,
    /// Optional hosted login prompt. Only login is supported.
    pub prompt: Option<String>,
    /// RP correlation state.
    pub state: Option<String>,
    /// OIDC nonce.
    pub nonce: Option<String>,
    /// S256 PKCE challenge.
    pub code_challenge: String,
    /// Must be S256.
    pub code_challenge_method: String,
}
/// Safe native consent page data, never a bearer token response.
#[derive(Serialize, ToSchema)]
pub struct Interaction {
    /// Current application requires verified passkey authentication.
    pub passkey_required: bool,
    /// Frozen organization selector, never selected by consent submission.
    pub organization_id: Option<Uuid>,
    /// Registered client display name.
    pub client_name: String,
    /// Validated RP redirect for display.
    pub redirect_uri: String,
    /// Frozen requested permissions.
    pub scopes: Vec<String>,
    /// Named agent and eligible owned connections for explicit consent.
    pub delegation: Option<AgentConsent>,
    /// Whether login completed for this interaction.
    pub authenticated: bool,
}
/// Credential-free hosted agent consent projection.
#[derive(Serialize, ToSchema)]
pub struct AgentConsent {
    /// API-verified registered agent; never inferred from a display name.
    pub is_agent: bool,
    /// Frozen developer-configured approval duration.
    pub authorization_duration_seconds: u32,
    /// Saved renewal custody lasts beyond an individual approval.
    pub retains_connection: bool,
    /// Configured connected service.
    pub service: String,
    /// Exact provider-defined permission strings for backend delivery.
    pub provider_scopes: Vec<String>,
    /// Registered agent display name.
    pub name: String,
    /// Registered connector for optional separate provider consent.
    pub connector_id: Uuid,
    /// Current eligible owned accounts.
    pub connections: Vec<ConsentConnection>,
}
/// Safe owned account selection with a checked generation.
#[derive(Serialize, ToSchema)]
pub struct ConsentConnection {
    /// Owned connection identifier.
    pub id: Uuid,
    /// Verified provider subject.
    pub subject: String,
    /// Provider-proved email, display metadata only.
    pub account_email: Option<String>,
    /// Generation displayed for approval.
    pub generation: u64,
}
/// Consent decision does not accept a redirect, principal or scope override.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteConsent {
    /// Approve the stored request, or deny it.
    pub approve: bool,
    /// Explicit owned connection selection for agent consent.
    pub connection_id: Option<Uuid>,
    /// Displayed connection generation; stale selections are rejected.
    pub connection_generation: Option<u64>,
    /// Legacy equality assertion; cannot override registered duration.
    pub duration_seconds: Option<u32>,
    /// Retired call budget; any supplied value is rejected.
    pub call_limit: Option<u32>,
}
/// Safe return target, consumed only by the hosted UI server's native redirect.
#[derive(Serialize, ToSchema)]
pub struct AuthorizationRedirect {
    /// Exactly registered RP destination with server-generated code/error and state.
    pub redirect_uri: String,
}
/// Fixed protocol error without internal diagnostics.
fn error(value: ProtocolError) -> ApiError {
    match value {
        ProtocolError::Unavailable => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        ProtocolError::DurationUnavailable => ApiError(
            StatusCode::BAD_REQUEST,
            "authorization_duration_unavailable",
        ),
        ProtocolError::InvalidScope => ApiError(StatusCode::BAD_REQUEST, "invalid_scope"),
        _ => ApiError(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}
/// Requires the configured UI origin and exactly one explicit server-held interaction proof.
fn proof<'a>(
    state: &BusinessState,
    directory: Uuid,
    id: Uuid,
    headers: &'a HeaderMap,
) -> Result<InteractionProof<'a>, ApiError> {
    let store = state.signing.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_unavailable",
    ))?;
    let origin = store
        .ui_origin()
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "ui_unavailable"))?;
    if headers.get_all("origin").iter().count() != 1
        || headers.get("origin").and_then(|v| v.to_str().ok())
            != url::Url::parse(origin)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .as_deref()
        || headers.get_all("x-interaction-proof").iter().count() != 1
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "invalid_interaction_origin",
        ));
    }
    let handle = headers
        .get("x-interaction-proof")
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    Ok(InteractionProof {
        directory: IdentityDirectoryId::from_uuid(directory),
        id: IdentityId::from_uuid(id),
        handle,
    })
}
/// Starts an authorization request; errors never redirect to an unvalidated URI.
#[utoipa::path(get,operation_id="interaction_authorize",path="/directories/{identity_directory_id}/oauth/authorize",params(("identity_directory_id"=Uuid,Path),AuthorizeQuery),responses((status=303,description="Trusted hosted UI redirect"),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn authorize(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    Query(input): Query<AuthorizeQuery>,
) -> Result<Response, ApiError> {
    if input.response_type != "code"
        || input.code_challenge_method != "S256"
        || input
            .prompt
            .as_deref()
            .is_some_and(|value| value != "login")
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let store = state.signing.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_unavailable",
    ))?;
    let mut redirect = store
        .begin_authorization(BeginAuthorization {
            directory: IdentityDirectoryId::from_uuid(directory),
            client: IdentityId::from_uuid(input.client_id),
            organization: input.organization_id.map(IdentityId::from_uuid),
            resource: input.resource,
            provider_scope: input.provider_scope,
            connector: input.connector_id.map(IdentityId::from_uuid),
            redirect_uri: input.redirect_uri,
            scope: input.scope,
            state: input.state,
            nonce: input.nonce,
            challenge: input.code_challenge,
        })
        .await
        .map_err(error)?;
    if input.prompt.as_deref() == Some("login") {
        redirect.push_str("&prompt=login");
    }
    Ok((
        StatusCode::SEE_OTHER,
        [
            ("location", redirect),
            ("cache-control", "no-store".into()),
            ("referrer-policy", "no-referrer".into()),
        ],
    )
        .into_response())
}
/// Reads consent-safe data only for the explicitly bound hosted UI request.
#[utoipa::path(get,operation_id="interaction_read",path="/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",params(("identity_directory_id"=Uuid,Path),("interaction_id"=Uuid,Path)),responses((status=200,description="Safe interaction",body=Interaction),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=403,description="Invalid origin",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let proof = proof(&state, directory, id, &headers)?;
    let result = state
        .signing
        .as_ref()
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_unavailable",
        ))?
        .interaction(proof)
        .await
        .map_err(error)?;
    Ok(no_store(Interaction {
        passkey_required: result.passkey_required,
        organization_id: result.organization_id.map(|id| *id.as_uuid()),
        client_name: result.client_name,
        redirect_uri: result.redirect_uri,
        scopes: result.scopes,
        authenticated: result.authenticated,
        delegation: result.delegation.map(|d| AgentConsent {
            is_agent: d.is_agent,
            authorization_duration_seconds: d.authorization_duration_seconds,
            retains_connection: d.retains_connection,
            name: d.name,
            service: d.service,
            provider_scopes: d.provider_scopes,
            connector_id: *d.connector.as_uuid(),
            connections: d
                .connections
                .into_iter()
                .map(|c| ConsentConnection {
                    id: *c.id.as_uuid(),
                    subject: c.subject,
                    account_email: c.account_email,
                    generation: c.generation,
                })
                .collect(),
        }),
    }))
}
/// Closed eligibility vocabulary; unknown statuses cannot imply permission.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationStatus {
    /// Current session needs passkey enrollment or sign-in.
    PasskeyRequired,
    /// The current session is eligible.
    Ready,
    /// An unbound request needs fresh customer login.
    ReauthenticationRequired,
    /// A bound stale attempt was terminated.
    RestartRequired,
    /// Registered approval period cannot fit remaining session authority.
    DurationUnavailable,
}
/// Nonbinding, API-owned authentication eligibility; restart may consume a stale bound request.
#[derive(Serialize, ToSchema)]
pub struct InteractionAuthentication {
    /// API-owned authentication and duration eligibility.
    pub status: AuthenticationStatus,
    /// Present only for a verified terminated application request.
    pub redirect_uri: Option<String>,
}
/// Checks current customer authentication before binding a provider interaction.
#[utoipa::path(post,operation_id="interaction_authentication",path="/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authentication",params(("identity_directory_id"=Uuid,Path),("interaction_id"=Uuid,Path)),responses((status=200,description="Authentication eligibility",body=InteractionAuthentication),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Missing customer session",body=crate::transport::ErrorBody),(status=403,description="Invalid origin",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn authentication(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let proof = proof(&state, directory, id, &headers)?;
    let session = bearer(&headers)?;
    let eligibility = state
        .signing
        .as_ref()
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_unavailable",
        ))?
        .authentication_eligibility(proof, &session)
        .await
        .map_err(error)?;
    let (status, redirect_uri) = match eligibility {
        AuthenticationEligibility::PasskeyRequired => (AuthenticationStatus::PasskeyRequired, None),
        AuthenticationEligibility::Ready => (AuthenticationStatus::Ready, None),
        AuthenticationEligibility::ReauthenticationRequired => {
            (AuthenticationStatus::ReauthenticationRequired, None)
        }
        AuthenticationEligibility::DurationUnavailable => {
            (AuthenticationStatus::DurationUnavailable, None)
        }
        AuthenticationEligibility::RestartRequired { redirect_uri } => {
            (AuthenticationStatus::RestartRequired, Some(redirect_uri))
        }
    };
    Ok(no_store(InteractionAuthentication {
        status,
        redirect_uri,
    }))
}
/// Binds the customer session supplied by the native-form UI server.
#[utoipa::path(post,operation_id="interaction_authenticate",path="/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",params(("identity_directory_id"=Uuid,Path),("interaction_id"=Uuid,Path)),responses((status=200,description="Bound session",body=crate::transport::Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Missing customer session",body=crate::transport::ErrorBody),(status=403,description="Invalid origin",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn authenticate(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let proof = proof(&state, directory, id, &headers)?;
    let session = bearer(&headers)?;
    state
        .signing
        .as_ref()
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_unavailable",
        ))?
        .authenticate_interaction(proof, &session)
        .await
        .map_err(error)?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
/// Completes consent once against the same current session and frozen request.
#[utoipa::path(post,operation_id="interaction_consent",path="/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent",params(("identity_directory_id"=Uuid,Path),("interaction_id"=Uuid,Path)),request_body=CompleteConsent,responses((status=200,description="Registered redirect",body=AuthorizationRedirect),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Missing customer session",body=crate::transport::ErrorBody),(status=403,description="Invalid origin",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn consent(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<CompleteConsent>,
) -> Result<Response, ApiError> {
    let proof = proof(&state, directory, id, &headers)?;
    let session = bearer(&headers)?;
    let redirect = state
        .signing
        .as_ref()
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_unavailable",
        ))?
        .consent(
            proof,
            &session,
            ConsentDecision {
                approve: input.approve,
                connection: input.connection_id.map(IdentityId::from_uuid),
                generation: input.connection_generation,
                duration_seconds: input.duration_seconds,
                call_limit: input.call_limit,
            },
        )
        .await
        .map_err(error)?;
    Ok(no_store(AuthorizationRedirect {
        redirect_uri: redirect,
    }))
}
/// Composes browser-facing authorization and server-to-server hosted interaction routes.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/directories/{identity_directory_id}/oauth/authorize",get(authorize))
    .route("/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",get(read))
    .route("/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authentication",post(authentication))
    .route("/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",post(authenticate))
    .route("/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent",post(consent))
}
