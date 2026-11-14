//! Explicit Customer Identity passkey contracts. Restricted grants and browser
//! proofs travel only through the trusted server/BFF boundary, never controller state.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    passkey_authentication::PgPasskeyAuthentication,
    passkey_management::PgPasskeyManagement,
    passkey_recovery::PgPasskeyRecovery,
    passkey_registration::PgPasskeyRegistration,
    passkey_signup::PgPasskeySignup,
    transport::{ApiError, Completed, SafeJson, SafePath as Path, trusted_source},
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
};
use customer_identity_application::passkey::*;
use customer_identity_domain::passkey::PasskeyName;
use identity_core_application::{
    authentication::input::{AttemptSource, Password},
    passkey::{CredentialResponse, PasskeyError},
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use utoipa::ToSchema;
use uuid::Uuid;

/// Fixed safe errors never include submitted authenticator data or provider errors.
impl From<PasskeyError> for ApiError {
    fn from(value: PasskeyError) -> Self {
        match value {
            PasskeyError::Invalid => Self(StatusCode::UNAUTHORIZED, "invalid_passkey_proof"),
            PasskeyError::StateChanged => Self(StatusCode::CONFLICT, "passkey_state_changed"),
            PasskeyError::RateLimited => Self(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            PasskeyError::Unavailable => Self(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        }
    }
}
impl From<CustomerPasskeyError> for ApiError {
    fn from(value: CustomerPasskeyError) -> Self {
        match value {
            CustomerPasskeyError::Invalid => Self(StatusCode::BAD_REQUEST, "invalid_request"),
            CustomerPasskeyError::Unauthenticated => {
                Self(StatusCode::UNAUTHORIZED, "invalid_passkey_proof")
            }
            CustomerPasskeyError::Conflict => Self(StatusCode::CONFLICT, "passkey_state_changed"),
            CustomerPasskeyError::RateLimited => {
                Self(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
            }
            CustomerPasskeyError::Unavailable => {
                Self(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
            }
        }
    }
}
/// Password-free admission; a password field is explicitly rejected.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Signup {
    /// Existing-email proof destination.
    pub identifier: String,
    /// Bounded customer profile.
    pub display_name: String,
}
/// Identifier-first authentication start.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Login {
    /// Directory-local email identifier.
    pub identifier: String,
}
/// Dedicated confirmed POST email proof; never consumed by GET.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailProof {
    /// Single-use proof delivered to the stored email.
    #[schema(write_only = true)]
    pub token: String,
}
/// Two-proof lost-all recovery start.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    /// Existing account identifier.
    pub identifier: String,
    /// One saved offline code, never a URL parameter.
    #[schema(write_only = true)]
    pub recovery_code: String,
}
/// Credential display name chosen before the registration challenge.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Register {
    /// Safe user-chosen name, maximum eighty characters.
    pub name: String,
}
/// Public authenticator response only; no caller-supplied verifier state is accepted.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    /// Public ceremony selector.
    pub ceremony_id: Uuid,
    /// Browser authenticator response, bounded by the HTTP body limit.
    pub response: serde_json::Value,
}
/// Explicit acknowledgment required before staged activation.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Confirm {
    /// User confirms the newly displayed kit was saved, or backup activation.
    pub saved: bool,
}
/// Existing password proof; never enrolled or stored by this endpoint.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordProof {
    /// Current password entered in a native server form.
    #[schema(write_only=true,format=Password)]
    pub password: String,
}
/// Immutable operation selected before fresh passkey verification.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Add a backup passkey.
    AddBackup,
    /// Replace all recovery codes.
    RotateRecoveryKit,
    /// Rename an owned credential.
    Rename {
        /// Scoped credential selector.
        id: Uuid,
        /// Expected security generation.
        revision: u64,
        /// Bounded safe display name.
        name: String,
    },
    /// Remove an owned credential.
    Remove {
        /// Scoped credential selector.
        id: Uuid,
        /// Expected security generation.
        revision: u64,
    },
}
/// Public options contain no authority or serialized server verification state.
#[derive(Serialize, ToSchema)]
pub struct Options {
    /// Public ceremony selector.
    pub ceremony_id: Uuid,
    /// Standard WebAuthn public options only.
    pub public_options: serde_json::Value,
}
/// Restricted BFF-only authority, never accepted as a normal session.
#[derive(Serialize, ToSchema)]
pub struct Grant {
    /// BFF must retain in an HttpOnly encrypted cookie or server state.
    pub enrollment_grant: String,
    /// Exclusive expiry.
    pub expires_at_seconds: i64,
}
/// One-time code display or backup confirmation step, with no normal session.
#[derive(Serialize, ToSchema)]
pub struct Staged {
    /// Rotated restricted acknowledgment authority.
    pub grant: Grant,
    /// New offline codes shown once; empty for backup enrollment.
    pub recovery_codes: Vec<String>,
}
/// Fresh passkey session is returned only after its audit transaction commits.
#[derive(Serialize, ToSchema)]
pub struct LoginResult {
    /// BFF-only bearer; set an HttpOnly cookie.
    pub access_token: String,
    /// Exclusive expiry.
    pub expires_at_seconds: i64,
}
/// Safe owned credential metadata.
#[derive(Serialize, ToSchema)]
pub struct Credential {
    /// Scoped selector.
    pub id: Uuid,
    /// Optimistic generation.
    pub revision: u64,
    /// Safe label.
    pub name: String,
    /// Signed backup capability.
    pub backup_eligible: bool,
    /// Latest signed backup state.
    pub backed_up: bool,
    /// Last accepted assertion time.
    pub last_used_at_seconds: Option<i64>,
}
/// Bounded own-account inventory.
#[derive(Serialize, ToSchema)]
pub struct Inventory {
    /// Active credentials only, at most twenty.
    pub items: Vec<Credential>,
}
/// Separate action capability and public options, consumed by the trusted BFF.
#[derive(Serialize, ToSchema)]
pub struct ManagementOptions {
    /// BFF-only action capability.
    pub grant: Grant,
    /// Public options for a target-bound UV assertion.
    pub options: Options,
}
/// Committed management outcome, never an authenticated session.
#[derive(Serialize, ToSchema)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ManagementResult {
    /// Mutation committed; existing sessions were revoked.
    Completed,
    /// Existing passkey authorized a restricted backup registration.
    Enrollment {
        /// BFF-only restricted authority.
        grant: Grant,
    },
    /// Previous codes are revoked; new plaintext appears once.
    RecoveryCodes {
        /// One-time offline codes.
        recovery_codes: Vec<String>,
    },
}
/// Upstream fresh proof start with a retained local enrollment grant.
#[derive(Serialize, ToSchema)]
pub struct ExternalEnrollment {
    /// BFF-only enrollment transaction.
    pub grant: Grant,
    /// Trusted provider authorization URL.
    pub authorization_url: String,
}
fn grant(value: PasskeyEnrollmentGrant) -> Grant {
    Grant {
        enrollment_grant: value.token.expose_secret().into(),
        expires_at_seconds: value.expires_at_seconds,
    }
}
fn options(value: PasskeyRegistrationOptions) -> Result<Options, ApiError> {
    Ok(Options {
        ceremony_id: Uuid::from_bytes(value.ceremony_id),
        public_options: serde_json::from_slice(&value.public_options)
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
    })
}
fn secret(headers: &HeaderMap, name: &'static str) -> Result<SessionToken, ApiError> {
    if headers.get_all(name).iter().count() != 1 {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_passkey_proof"));
    }
    SessionToken::new(
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_passkey_proof"))?
            .into(),
    )
    .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))
}
fn source(
    state: &BusinessState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<AttemptSource, ApiError> {
    let expected = state
        .ui_origin
        .as_deref()
        .and_then(|v| url::Url::parse(v).ok())
        .map(|v| v.origin().ascii_serialization())
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "ui_unavailable"))?;
    if headers.get_all("origin").iter().count() != 1
        || headers.get("origin").and_then(|v| v.to_str().ok()) != Some(expected.as_str())
        || headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) == Some("cross-site")
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "invalid_origin"));
    }
    if headers.get_all("x-forwarded-for").iter().count() > 1 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"));
    }
    let forwarded = headers
        .get("x-forwarded-for")
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"))?;
    AttemptSource::new(trusted_source(peer.ip(), forwarded, &state.trusted_proxies)?.to_string())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))
}
fn base<'a>(
    state: &'a BusinessState,
    directory: Uuid,
    browser: &'a SessionToken,
    source: &'a AttemptSource,
) -> Result<
    PgPasskeyAuthentication<'a, identity_core_adapters::envelope::LocalSecretEnvelope>,
    ApiError,
> {
    let (verifier, revision) = state.passkeys.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "passkeys_unavailable",
    ))?;
    Ok(PgPasskeyAuthentication {
        challenges: state.challenges.as_ref().ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "delivery_unavailable",
        ))?,
        directory: IdentityDirectoryId::from_uuid(directory),
        browser,
        source,
        verifier,
        deployment: state.deployment_id,
        configuration_revision: *revision,
        management: None,
    })
}
fn registration<'a>(
    base: &'a PgPasskeyAuthentication<'a, identity_core_adapters::envelope::LocalSecretEnvelope>,
    grant: &'a SessionToken,
) -> PgPasskeyRegistration<'a, identity_core_adapters::envelope::LocalSecretEnvelope> {
    PgPasskeyRegistration {
        challenges: base.challenges,
        directory: base.directory,
        grant,
        browser: base.browser,
        source: base.source,
        verifier: base.verifier,
        deployment: base.deployment,
        configuration_revision: base.configuration_revision,
    }
}
fn response(input: &Finish) -> Result<CredentialResponse, ApiError> {
    CredentialResponse::new(
        serde_json::to_vec(&input.response)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
    )
    .map_err(Into::into)
}
fn credential(input: &Finish) -> Result<Vec<u8>, ApiError> {
    use base64::Engine;
    let raw = input.response["rawId"]
        .as_str()
        .filter(|s| s.len() <= 1366)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))
}

/// Signup with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_signup",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/signup",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=Signup,responses((status=200,description="Completed",body=crate::enrollment_http::Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn signup(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Signup>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    PgPasskeySignup {
        challenges: b.challenges,
        source: &source,
        configuration_revision: b.configuration_revision,
    }
    .request(RequestPasskeySignup {
        directory: b.directory,
        identifier: input.identifier,
        display_name: input.display_name,
        browser: secret(&headers, "x-customer-browser")?,
    })
    .await?;
    Ok(no_store(crate::enrollment_http::Accepted {
        status: "accepted",
    }))
}

/// Signup verify with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_signup_verify",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/signup/verify",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=EmailProof,responses((status=200,description="Completed",body=Grant),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn signup_verify(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<EmailProof>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let result = PgPasskeySignup {
        challenges: b.challenges,
        source: &source,
        configuration_revision: b.configuration_revision,
    }
    .verify(VerifyPasskeySignup {
        directory: b.directory,
        kind: PasskeySignupProof::Signup,
        token: SessionToken::new(input.token)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        browser: secret(&headers, "x-customer-browser")?,
    })
    .await?;
    Ok(no_store(grant(result)))
}

/// Invitation verify with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_invitation_verify",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/invitation/verify",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=EmailProof,responses((status=200,description="Completed",body=Grant),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn invitation_verify(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<EmailProof>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let result = PgPasskeySignup {
        challenges: b.challenges,
        source: &source,
        configuration_revision: b.configuration_revision,
    }
    .verify(VerifyPasskeySignup {
        directory: b.directory,
        kind: PasskeySignupProof::Invitation,
        token: SessionToken::new(input.token)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        browser: secret(&headers, "x-customer-browser")?,
    })
    .await?;
    Ok(no_store(grant(result)))
}

/// Recovery with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_recovery",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=Recovery,responses((status=200,description="Completed",body=crate::enrollment_http::Accepted),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn recovery(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Recovery>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    PgPasskeyRecovery {
        challenges: b.challenges,
        source: &source,
        configuration_revision: b.configuration_revision,
    }
    .request(RequestPasskeyRecovery {
        directory: b.directory,
        identifier: input.identifier,
        code: SessionToken::new(input.recovery_code)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        browser: secret(&headers, "x-customer-browser")?,
    })
    .await?;
    Ok(no_store(crate::enrollment_http::Accepted {
        status: "accepted",
    }))
}

/// Recovery verify with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_recovery_verify",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery/verify",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=EmailProof,responses((status=200,description="Completed",body=Grant),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn recovery_verify(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<EmailProof>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let result = PgPasskeyRecovery {
        challenges: b.challenges,
        source: &source,
        configuration_revision: b.configuration_revision,
    }
    .verify(VerifyPasskeyRecovery {
        directory: b.directory,
        token: SessionToken::new(input.token)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        browser: secret(&headers, "x-customer-browser")?,
    })
    .await?;
    Ok(no_store(grant(result)))
}

/// Registration begin with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_registration_begin",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/begin",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof"),("x-passkey-grant"=String,Header,description="Restricted BFF-only authority, never a normal session")),request_body=Register,responses((status=200,description="Completed",body=Options),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn registration_begin(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Register>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let authority = secret(&headers, "x-passkey-grant")?;
    let port = registration(&b, &authority);
    Ok(no_store(options(
        port.begin(
            PasskeyName::new(input.name)
                .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        )
        .await?,
    )?))
}

/// Registration finish with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_registration_finish",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/finish",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof"),("x-passkey-grant"=String,Header,description="Restricted BFF-only authority, never a normal session")),request_body=Finish,responses((status=200,description="Completed",body=Staged),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn registration_finish(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Finish>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let authority = secret(&headers, "x-passkey-grant")?;
    let port = registration(&b, &authority);
    let result = port
        .complete(*input.ceremony_id.as_bytes(), response(&input)?)
        .await?;
    Ok(no_store(Staged {
        grant: grant(result.grant),
        recovery_codes: result
            .recovery_codes
            .into_iter()
            .map(|s| s.expose_secret().into())
            .collect(),
    }))
}

/// Registration confirm with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_registration_confirm",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/confirm",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof"),("x-passkey-grant"=String,Header,description="Restricted BFF-only authority, never a normal session")),request_body=Confirm,responses((status=200,description="Completed",body=Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn registration_confirm(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Confirm>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let authority = secret(&headers, "x-passkey-grant")?;
    let port = registration(&b, &authority);
    port.confirm(input.saved).await?;
    Ok(no_store(Completed {
        status: "completed",
    }))
}

/// Login begin with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_login_begin",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/login/begin",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=Login,responses((status=200,description="Completed",body=Options),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn login_begin(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Login>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    Ok(no_store(options(b.begin(input.identifier).await?)?))
}

/// Login finish with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_login_finish",path="/v1/identity-directories/{identity_directory_id}/auth/passkeys/login/finish",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=Finish,responses((status=200,description="Completed",body=LoginResult),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn login_finish(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Finish>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let result = b
        .complete(
            *input.ceremony_id.as_bytes(),
            credential(&input)?,
            response(&input)?,
        )
        .await?;
    Ok(no_store(LoginResult {
        access_token: result.token.expose_secret().into(),
        expires_at_seconds: result.expires_at_seconds,
    }))
}

/// Password enrollment with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_password_enrollment",path="/v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/password",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=PasswordProof,responses((status=200,description="Completed",body=Grant),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn password_enrollment(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PasswordProof>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let session = bearer(&headers)?;
    let port = crate::passkey_enrollment::PgPasskeyPasswordEnrollment {
        challenges: b.challenges,
        passwords: state.passwords.as_ref(),
        directory: b.directory,
        session: &session,
        browser: &browser,
        source: &source,
        configuration_revision: b.configuration_revision,
    };
    Ok(no_store(grant(
        port.authorize(
            Password::new(input.password)
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        )
        .await?,
    )))
}

/// Inventory with current policy, browser and atomic proof checks.
#[utoipa::path(get,operation_id="passkey_inventory",path="/v1/identity-directories/{identity_directory_id}/me/passkeys",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),responses((status=200,description="Completed",body=Inventory),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn inventory(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let session = bearer(&headers)?;
    let manager = PgPasskeyManagement {
        authentication: b,
        session: &session,
    };
    let items = manager
        .list()
        .await?
        .into_iter()
        .map(|key| Credential {
            id: Uuid::from_bytes(key.id),
            revision: key.revision,
            name: key.name,
            backup_eligible: key.backup_eligible,
            backed_up: key.backed_up,
            last_used_at_seconds: key.last_used_at_seconds,
        })
        .collect();
    Ok(no_store(Inventory { items }))
}

/// Management begin with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_management_begin",path="/v1/identity-directories/{identity_directory_id}/me/passkeys/actions/begin",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof")),request_body=Action,responses((status=200,description="Completed",body=ManagementOptions),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn management_begin(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Action>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let session = bearer(&headers)?;
    let manager = PgPasskeyManagement {
        authentication: b,
        session: &session,
    };
    let action = match input {
        Action::AddBackup => PasskeyAction::AddBackup,
        Action::RotateRecoveryKit => PasskeyAction::RotateRecoveryKit,
        Action::Rename { id, revision, name } => PasskeyAction::Rename {
            id: *id.as_bytes(),
            revision,
            name: PasskeyName::new(name)
                .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?,
        },
        Action::Remove { id, revision } => PasskeyAction::Remove {
            id: *id.as_bytes(),
            revision,
        },
    };
    let result = manager.begin(action).await?;
    Ok(no_store(ManagementOptions {
        grant: grant(result.grant),
        options: options(result.options)?,
    }))
}

/// Management finish with current policy, browser and atomic proof checks.
#[utoipa::path(post,operation_id="passkey_management_finish",path="/v1/identity-directories/{identity_directory_id}/me/passkeys/actions/finish",params(("identity_directory_id"=Uuid,Path),("x-customer-browser"=String,Header,description="Independent BFF-held browser proof"),("x-passkey-grant"=String,Header,description="Restricted BFF-only authority, never a normal session")),request_body=Finish,responses((status=200,description="Completed",body=ManagementResult),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin or permission",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=413,description="Body too large",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn management_finish(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<Finish>,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let session = bearer(&headers)?;
    let authority = secret(&headers, "x-passkey-grant")?;
    let manager = PgPasskeyManagement {
        authentication: b,
        session: &session,
    };
    let result = manager
        .complete(
            &authority,
            *input.ceremony_id.as_bytes(),
            credential(&input)?,
            response(&input)?,
        )
        .await?;
    Ok(no_store(match result {
        PasskeyManagementResult::Completed => ManagementResult::Completed,
        PasskeyManagementResult::Enrollment(value) => ManagementResult::Enrollment {
            grant: grant(value),
        },
        PasskeyManagementResult::RecoveryCodes(codes) => ManagementResult::RecoveryCodes {
            recovery_codes: codes
                .into_iter()
                .map(|s| s.expose_secret().into())
                .collect(),
        },
    }))
}

/// Composes explicitly scoped passkey operations under the existing body/security middleware.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/external/{provider_id}/start",post(external_enrollment))
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/signup",
            post(signup),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/signup/verify",
            post(signup_verify),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/invitation/verify",
            post(invitation_verify),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery",
            post(recovery),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery/verify",
            post(recovery_verify),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/begin",
            post(registration_begin),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/finish",
            post(registration_finish),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/confirm",
            post(registration_confirm),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/login/begin",
            post(login_begin),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/passkeys/login/finish",
            post(login_finish),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/password",
            post(password_enrollment),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/passkeys",
            get(inventory),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/passkeys/actions/begin",
            post(management_begin),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/passkeys/actions/finish",
            post(management_finish),
        )
}

/// Starts fresh upstream proof for exactly one existing linked customer account.
#[utoipa::path(post,operation_id="passkey_external_enrollment",path="/v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/external/{provider_id}/start",params(("identity_directory_id"=Uuid,Path),("provider_id"=Uuid,Path),("x-customer-browser"=String,Header)),responses((status=200,description="Pending fresh proof",body=ExternalEnrollment),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid proof",body=crate::transport::ErrorBody),(status=403,description="Invalid origin",body=crate::transport::ErrorBody),(status=409,description="Current state changed",body=crate::transport::ErrorBody),(status=429,description="Rate limited",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn external_enrollment(
    State(state): State<Arc<BusinessState>>,
    Path((directory, provider)): Path<(Uuid, Uuid)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let source = source(&state, peer, &headers)?;
    let browser = secret(&headers, "x-customer-browser")?;
    let b = base(&state, directory, &browser, &source)?;
    let session = bearer(&headers)?;
    let federation = state.federation.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "federation_unavailable",
    ))?;
    let port = crate::passkey_enrollment::PgPasskeyExternalEnrollment {
        challenges: b.challenges,
        federation,
        directory: b.directory,
        session: &session,
        browser: &browser,
        source: &source,
        configuration_revision: b.configuration_revision,
    };
    let result = port.start(IdentityId::from_uuid(provider)).await?;
    let selector = url::Url::parse(&result.redirect.authorization_url)
        .ok()
        .and_then(|url| {
            url.query_pairs()
                .find(|(k, _)| k == "state")
                .and_then(|(_, v)| v.split_once('.').map(|(id, _)| id.to_owned()))
        })
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let secure = if state.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "customer_external_{selector}={}; Path=/v1/identity-directories/{directory}/auth/external/{provider}/callback; HttpOnly; SameSite=Lax; Max-Age=300{secure}",
        result.redirect.browser_proof
    );
    let mut response = no_store(ExternalEnrollment {
        grant: grant(result.grant),
        authorization_url: result.redirect.authorization_url,
    });
    response.headers_mut().insert(
        "set-cookie",
        axum::http::HeaderValue::from_str(&cookie)
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
    );
    Ok(response)
}
