//! Customer onboarding HTTP contracts with pre-hash limiting and non-disclosing starts.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{
        ApiError, Completed, ExpectedRevision, SafeJson, SafePath as Path, trusted_source,
    },
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use customer_identity_application::{
    challenge::{CompleteChallenge, CustomerChallenges},
    enrollment::{CustomerEnrollment, SignupCustomer, enroll_password},
};
use customer_identity_domain::challenge::ChallengePurpose;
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

/// Pending signup intent; password is never logged or returned.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Signup {
    /// Email identifier whose ownership must be proved.
    pub identifier: String,
    /// Nonblank bounded display profile.
    pub display_name: String,
    /// Exact password bytes, at least twelve characters and at most 1024 UTF-8 bytes.
    pub password: String,
}
/// Same response for known/unknown or policy-disallowed public starts.
#[derive(Serialize, ToSchema)]
pub struct Accepted {
    /// Fixed non-disclosing response.
    pub status: &'static str,
}
/// Token consumption does not infer a purpose from the bearer itself.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsumeChallenge {
    /// One-use selector plus independent random secret.
    pub token: String,
}
/// Recipient-controlled initial credential for an administrator invitation.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvitation {
    /// Invitation proof delivered to the stored recipient.
    pub token: String,
    /// Initial password, never selected by the inviting administrator.
    pub password: String,
}
/// Recipient-controlled replacement credential after a recovery proof.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoveryComplete {
    /// Dedicated recovery proof, never a session or invitation token.
    pub token: String,
    /// New password satisfying the current enrollment policy.
    pub new_password: String,
}
/// Non-disclosing verification or recovery start.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VerificationStart {
    /// Recipient identifier; unknown accounts receive the same response.
    pub identifier: String,
}
/// Non-disclosing password recovery request.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoveryStart {
    /// Recipient identifier; no account existence is disclosed.
    pub identifier: String,
}
/// Administrator invitation intent without credentials or ownership controls.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteCustomer {
    /// Recipient email to verify independently.
    pub identifier: String,
    /// Display name used only when creating a new pending account.
    pub display_name: String,
}
/// Safe administrator delivery receipt; the bearer is sent only to its recipient.
#[derive(Serialize, ToSchema)]
pub struct Invitation {
    /// Non-secret challenge identifier.
    pub id: Uuid,
    /// Directory-local pending customer.
    pub user_id: Uuid,
    /// Expiration in Unix seconds.
    pub expires_at_seconds: i64,
}
/// Missing explicit delivery configuration cannot silently discard onboarding mail.
fn challenges(
    state: &BusinessState,
) -> Result<
    &crate::challenge_store::PgChallengeStore<
        identity_core_adapters::envelope::LocalSecretEnvelope,
    >,
    ApiError,
> {
    state.challenges.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "delivery_unavailable",
    ))
}
/// Limits before account lookup or expensive hashing using only trusted peer information.
pub(crate) async fn limit(
    state: &BusinessState,
    directory: Uuid,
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
    let login = LoginIdentifier::new(identifier.into())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let source = AttemptSource::new(source.to_string())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    state
        .store
        .consume(
            IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(directory),
            },
            &login,
            &source,
        )
        .await
        .map_err(|error| match error {
            AttemptError::Denied => ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            AttemptError::Unavailable => ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        })
}
/// Binds completion to the trusted route purpose and applies password policy before persistence.
async fn complete(
    state: &BusinessState,
    directory: Uuid,
    peer: SocketAddr,
    headers: HeaderMap,
    token: String,
    password: Option<String>,
    purpose: ChallengePurpose,
) -> Result<Response, ApiError> {
    let selector = token
        .split_once('.')
        .and_then(|(id, _)| Uuid::parse_str(id).ok())
        .unwrap_or(Uuid::nil())
        .to_string();
    limit(state, directory, peer, &headers, &selector).await?;
    let port = challenges(state)?;
    let password = match password {
        Some(value) => Some(enroll_password(state.passwords.as_ref(), value).await?),
        None => None,
    };
    port.complete(CompleteChallenge {
        directory: IdentityDirectoryId::from_uuid(directory),
        purpose,
        token: SessionToken::new(token)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        password,
    })
    .await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}
/// Creates a pending account only when current public signup policy permits.
#[utoipa::path(post,operation_id="customer_signup",path="/v1/identity-directories/{identity_directory_id}/auth/signup",params(("identity_directory_id"=Uuid,Path)),request_body=Signup,responses((status=200,description="Operation completed",body=Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn signup(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Signup>,
) -> Result<Response, ApiError> {
    limit(&state, directory, peer, &headers, &input.identifier).await?;
    let port = challenges(&state)?;
    let password = enroll_password(state.passwords.as_ref(), input.password).await?;
    port.signup(SignupCustomer {
        directory: IdentityDirectoryId::from_uuid(directory),
        identifier: input.identifier,
        display_name: input.display_name,
        password,
    })
    .await?;
    Ok(no_store(Accepted { status: "accepted" }))
}
/// Completes only a valid activation proof in the selected directory.
#[utoipa::path(post,operation_id="customer_activation",path="/v1/identity-directories/{identity_directory_id}/auth/activation",params(("identity_directory_id"=Uuid,Path)),request_body=ConsumeChallenge,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn activation(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ConsumeChallenge>,
) -> Result<Response, ApiError> {
    complete(
        &state,
        directory,
        peer,
        headers,
        input.token,
        None,
        ChallengePurpose::Activation,
    )
    .await
}
/// Completes only a valid verification proof in the selected directory.
#[utoipa::path(post,operation_id="customer_verification",path="/v1/identity-directories/{identity_directory_id}/auth/verification",params(("identity_directory_id"=Uuid,Path)),request_body=ConsumeChallenge,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn verification(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ConsumeChallenge>,
) -> Result<Response, ApiError> {
    complete(
        &state,
        directory,
        peer,
        headers,
        input.token,
        None,
        ChallengePurpose::Verification,
    )
    .await
}
/// Completes only a valid invitation proof in the selected directory.
#[utoipa::path(post,operation_id="customer_accept_invitation",path="/v1/identity-directories/{identity_directory_id}/auth/invitations/accept",params(("identity_directory_id"=Uuid,Path)),request_body=AcceptInvitation,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn accept_invitation(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<AcceptInvitation>,
) -> Result<Response, ApiError> {
    complete(
        &state,
        directory,
        peer,
        headers,
        input.token,
        Some(input.password),
        ChallengePurpose::Invitation,
    )
    .await
}
/// Completes only a valid recovery proof in the selected directory.
#[utoipa::path(post,operation_id="customer_recovery_complete",path="/v1/identity-directories/{identity_directory_id}/auth/recovery/complete",params(("identity_directory_id"=Uuid,Path)),request_body=RecoveryComplete,responses((status=200,description="Operation completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn recovery_complete(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<RecoveryComplete>,
) -> Result<Response, ApiError> {
    complete(
        &state,
        directory,
        peer,
        headers,
        input.token,
        Some(input.new_password),
        ChallengePurpose::Recovery,
    )
    .await
}
/// Starts verification resend without disclosing account existence.
#[utoipa::path(post,operation_id="customer_verification_resend",path="/v1/identity-directories/{identity_directory_id}/auth/verification/resend",params(("identity_directory_id"=Uuid,Path)),request_body=VerificationStart,responses((status=200,description="Operation completed",body=Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn verification_resend(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<VerificationStart>,
) -> Result<Response, ApiError> {
    limit(&state, directory, peer, &headers, &input.identifier).await?;
    challenges(&state)?
        .resend(
            IdentityDirectoryId::from_uuid(directory),
            input.identifier,
            false,
        )
        .await?;
    Ok(no_store(Accepted { status: "accepted" }))
}
/// Starts recovery start without disclosing account existence.
#[utoipa::path(post,operation_id="customer_recovery_start",path="/v1/identity-directories/{identity_directory_id}/auth/recovery",params(("identity_directory_id"=Uuid,Path)),request_body=RecoveryStart,responses((status=200,description="Operation completed",body=Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn recovery_start(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<RecoveryStart>,
) -> Result<Response, ApiError> {
    limit(&state, directory, peer, &headers, &input.identifier).await?;
    challenges(&state)?
        .resend(
            IdentityDirectoryId::from_uuid(directory),
            input.identifier,
            true,
        )
        .await?;
    Ok(no_store(Accepted { status: "accepted" }))
}
/// Invites a pending customer with atomic account, outbox and administrator audit changes.
#[utoipa::path(post,operation_id="customer_invite",path="/v1/admin/identity-directories/{identity_directory_id}/users/invitations",params(("identity_directory_id"=Uuid,Path)),request_body=InviteCustomer,responses((status=200,description="Operation completed",body=Invitation),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn invite(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<InviteCustomer>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let result = challenges(&state)?
        .invite(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            input.identifier,
            input.display_name,
        )
        .await?;
    Ok(no_store(Invitation {
        id: *result.challenge.id.as_uuid(),
        user_id: *result.user.as_uuid(),
        expires_at_seconds: result.challenge.expires_at_seconds,
    }))
}
/// Resends activation at the expected customer revision under current signup policy.
#[utoipa::path(post,operation_id="customer_activation_resend",path="/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/activation/resend",params(("identity_directory_id"=Uuid,Path),("user_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid authentication or proof",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=429,description="Attempt limit reached",body=crate::transport::ErrorBody),(status=503,description="Required dependency unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn activation_resend(
    State(state): State<Arc<BusinessState>>,
    Path((directory, user)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    challenges(&state)?
        .issue(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(user),
            input.validate()?,
            ChallengePurpose::Activation,
        )
        .await?;
    Ok(no_store(Accepted { status: "accepted" }))
}
/// Registers explicit onboarding routes without accepting client-provided scope or purpose.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
.route("/v1/identity-directories/{identity_directory_id}/auth/signup",post(signup))
.route("/v1/identity-directories/{identity_directory_id}/auth/activation",post(activation))
.route("/v1/identity-directories/{identity_directory_id}/auth/verification",post(verification))
.route("/v1/identity-directories/{identity_directory_id}/auth/invitations/accept",post(accept_invitation))
.route("/v1/identity-directories/{identity_directory_id}/auth/recovery/complete",post(recovery_complete))
.route("/v1/identity-directories/{identity_directory_id}/auth/verification/resend",post(verification_resend))
.route("/v1/identity-directories/{identity_directory_id}/auth/recovery",post(recovery_start))
.route("/v1/admin/identity-directories/{identity_directory_id}/users/invitations",post(invite))
.route("/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/activation/resend",post(activation_resend))
}
