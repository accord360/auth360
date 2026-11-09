//! Narrow protocol operations; transports never decide client or scope authority.
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe protocol failure categories with no secret or storage diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Malformed or unsupported input.
    InvalidRequest,
    /// Client credentials or grant policy do not authenticate.
    InvalidClient,
    /// Expired, replayed, mismatched or currently unauthorized grant.
    InvalidGrant,
    /// Requested scopes are outside current authority.
    InvalidScope,
    /// Proof is absent, malformed, stale, mismatched or replayed.
    InvalidProof,
    /// Registered duration cannot fit current session authority.
    DurationUnavailable,
    /// Persistent state or configured custody cannot complete.
    Unavailable,
}
/// Explicit confidential-client authentication and machine grant request.
pub struct MachineGrant<'a> {
    /// Trusted route boundary.
    pub directory: IdentityDirectoryId,
    /// Client decoded by the HTTP Basic transport adapter.
    pub client: IdentityId,
    /// Client secret, retained only for verification.
    pub secret: &'a SessionToken,
    /// Space-separated qualified API scope names.
    pub scope: &'a str,
    /// Optional raw proof; validation is owned by the protocol adapter.
    pub dpop: Option<&'a str>,
}
/// Secret-bearing token output, deliberately not Debug.
pub struct IssuedToken {
    /// Present only for a provider-scope authorization bound to this client/customer.
    pub provider_authorization_id: Option<IdentityId>,
    /// Signed access token, only returned after persistence and audit commit.
    pub access_token: String,
    /// Optional OIDC identity credential.
    pub id_token: Option<String>,
    /// Optional rotating opaque refresh credential.
    pub refresh_token: Option<String>,
    /// Whether proof-of-possession is required on resource requests.
    pub proof_bound: bool,
    /// Lifetime in seconds.
    pub expires_in: u32,
    /// Exact approved qualified scopes.
    pub scope: String,
}
/// Transactional issuance capability for confidential machine clients.
pub trait MachineTokenIssuer: Send + Sync {
    /// Authenticates the current client and commits bounded authority with its audit.
    fn issue_machine(
        &self,
        request: MachineGrant<'_>,
    ) -> impl Future<Output = Result<IssuedToken, ProtocolError>> + Send;
}

/// Actual supported readiness, distinct from a registered but unusable client.
pub struct ProtocolReadiness {
    /// Persisted immutable issuer.
    pub issuer: String,
    /// At least one currently usable confidential machine registration and key.
    pub machine: bool,
    /// Hosted UI, usable key and at least one eligible interactive registration.
    pub interactive: bool,
    /// At least one usable browser client allows OpenID Connect.
    pub oidc: bool,
    /// At least one ready interactive client enables refresh rotation.
    pub refresh: bool,
    /// A ready interactive public client exists.
    pub public_client: bool,
    /// A ready confidential client exists.
    pub confidential_client: bool,
}
/// Reads current protocol eligibility without granting authorization.
pub trait ProtocolReadinessReader: Send + Sync {
    /// Tests directory, current client policy and active custody; UI is not needed for machines.
    fn protocol_readiness(
        &self,
        directory: IdentityDirectoryId,
    ) -> impl Future<Output = Result<ProtocolReadiness, ProtocolError>> + Send;
}

/// Client-authenticated online token operation, scoped by the trusted route.
pub struct InspectToken<'a> {
    /// Trusted directory.
    pub directory: IdentityDirectoryId,
    /// Calling confidential client.
    pub client: IdentityId,
    /// Calling client secret.
    pub secret: Option<&'a SessionToken>,
    /// Presented issued token; never logged or persisted in plaintext.
    pub token: &'a str,
}
/// Safe active-token projection; inactive tokens return no metadata.
pub struct ActiveToken {
    /// Issuing client.
    pub client: IdentityId,
    /// Subject string, a user or client principal.
    pub subject: String,
    /// Immutable issuer.
    pub issuer: String,
    /// Approved current resource audiences.
    pub audiences: Vec<String>,
    /// Approved current scope values.
    pub scope: String,
    /// Exclusive expiry in Unix seconds.
    pub expires_at: i64,
    /// Optional proof-key thumbprint.
    pub proof_thumbprint: Option<String>,
}
/// Online validation and revocation always authenticate the owning client first.
pub trait TokenInspection: Send + Sync {
    /// Returns None for unknown, foreign, expired or currently invalid tokens.
    fn introspect(
        &self,
        request: InspectToken<'_>,
    ) -> impl Future<Output = Result<Option<ActiveToken>, ProtocolError>> + Send;
    /// Idempotently revokes known owned tokens without disclosing their existence.
    fn revoke_token(
        &self,
        request: InspectToken<'_>,
    ) -> impl Future<Output = Result<(), ProtocolError>> + Send;
}

/// Authorization-code exchange authenticated according to the registered client method.
pub struct CodeExchange<'a> {
    /// Trusted directory route.
    pub directory: IdentityDirectoryId,
    /// Registered requesting client.
    pub client: IdentityId,
    /// Present only for confidential-client authentication.
    pub secret: Option<&'a SessionToken>,
    /// One-time opaque code.
    pub code: &'a str,
    /// Exact original redirect URI.
    pub redirect_uri: &'a str,
    /// S256 verifier with RFC 7636 syntax and length.
    pub verifier: &'a str,
    /// Optional proof, required by client policy.
    pub dpop: Option<&'a str>,
}
/// Exchanges one code in a current-authority transaction.
pub trait CodeTokenIssuer: Send + Sync {
    /// Commits code consumption, new grant, tokens and audit atomically.
    fn exchange_code(
        &self,
        request: CodeExchange<'_>,
    ) -> impl Future<Output = Result<IssuedToken, ProtocolError>> + Send;
}

/// A rotating refresh request may narrow, but cannot expand, its predecessor ceiling.
pub struct RefreshExchange<'a> {
    /// Trusted directory route.
    pub directory: IdentityDirectoryId,
    /// Registered client.
    pub client: IdentityId,
    /// Confidential client authentication, absent for public clients.
    pub secret: Option<&'a SessionToken>,
    /// Opaque refresh credential.
    pub refresh_token: &'a str,
    /// Optional explicit subset of the predecessor's scope values.
    pub scope: Option<&'a str>,
    /// Proof preserving the family's original key binding.
    pub dpop: Option<&'a str>,
}
/// Atomic refresh rotation and family-wide replay invalidation.
pub trait RefreshTokenIssuer: Send + Sync {
    /// Rechecks current state before rotating; replay revocation commits despite rejection.
    fn exchange_refresh(
        &self,
        request: RefreshExchange<'_>,
    ) -> impl Future<Output = Result<IssuedToken, ProtocolError>> + Send;
}

/// Online OIDC resource request bound to its actual HTTP authorization scheme.
pub struct UserInfoRequest<'a> {
    /// Trusted directory route.
    pub directory: IdentityDirectoryId,
    /// Presented access credential.
    pub access_token: &'a str,
    /// Whether the transport used the DPoP authorization scheme.
    pub proof_scheme: bool,
    /// Optional request-bound proof with access-token hash.
    pub dpop: Option<&'a str>,
}
/// Current customer claims, filtered by the token's approved intrinsic scopes.
pub struct UserInfoClaims {
    /// Stable directory-local customer identity.
    pub subject: IdentityId,
    /// Name only when profile was approved.
    pub name: Option<String>,
    /// Verified identifier only when email was approved.
    pub email: Option<String>,
}
/// Online user claims require current family/session/method and proof validity.
pub trait UserInfoReader: Send + Sync {
    /// Rejects machine tokens and revoked user authority without leaking profile data.
    fn user_info(
        &self,
        request: UserInfoRequest<'_>,
    ) -> impl Future<Output = Result<UserInfoClaims, ProtocolError>> + Send;
}

/// RP-initiated logout uses signed identity evidence, never a caller-supplied session ID.
pub struct LogoutRequest<'a> {
    /// Trusted directory route.
    pub directory: IdentityDirectoryId,
    /// Previously issued ID token binding client, customer and session.
    pub id_token_hint: &'a str,
    /// Optional exact registered return URI.
    pub post_logout_redirect_uri: Option<&'a str>,
    /// Bounded RP state returned only to the registered target.
    pub state: Option<&'a str>,
}
/// Revokes the bound session and its families with atomic audit.
pub trait RelyingPartyLogout: Send + Sync {
    /// Returns an optional validated destination after revocation commits.
    fn logout(
        &self,
        request: LogoutRequest<'_>,
    ) -> impl Future<Output = Result<Option<String>, ProtocolError>> + Send;
}
