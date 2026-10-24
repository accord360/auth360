//! Method-aware external login and explicit account linking contracts.
use crate::administration::AdministrationError;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Transient redirect and independent browser binding; neither is persisted in plaintext.
pub struct ExternalRedirect {
    /// Checked upstream authorization URL containing one-use state and PKCE challenge.
    pub authorization_url: String,
    /// Independent HttpOnly browser proof, never serialized as UI state.
    pub browser_proof: String,
}
/// Local login result contains no upstream access or refresh tokens.
pub struct ExternalResult {
    /// Issued local bearer for login; linking issues no new session.
    pub session: Option<String>,
    /// Local session lifetime when issued.
    pub expires_in_seconds: Option<u32>,
}
/// Safe linked identity metadata, not provider credentials.
pub struct LinkedIdentity {
    /// Scoped link identity.
    pub id: IdentityId,
    /// Scoped provider identity.
    pub provider: IdentityId,
    /// Exact issuer.
    pub issuer: String,
    /// Current link eligibility.
    pub active: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Explicit scope, upstream provider, callback proof and browser binding.
pub struct ExternalCallback<'a> {
    /// Trusted route directory.
    pub directory: IdentityDirectoryId,
    /// Trusted route provider.
    pub provider: IdentityId,
    /// Single-use state returned by the provider.
    pub state: &'a str,
    /// Independent browser cookie binding.
    pub browser_proof: &'a str,
    /// Upstream code, bounded before network access.
    pub code: &'a str,
}
/// Federation lifecycle always rechecks current method evidence and local policy.
pub trait ExternalIdentity: Send + Sync {
    /// Starts login or explicit linking to a recent currently authenticated session.
    fn start_external(
        &self,
        directory: IdentityDirectoryId,
        provider: IdentityId,
        link: Option<&SessionToken>,
    ) -> impl Future<Output = Result<ExternalRedirect, AdministrationError>> + Send;
    /// Starts with a callback derived exclusively from the trusted hosted UI origin.
    fn start_external_hosted(
        &self,
        directory: IdentityDirectoryId,
        provider: IdentityId,
        link: Option<&SessionToken>,
    ) -> impl Future<Output = Result<ExternalRedirect, AdministrationError>> + Send;
    /// Validates both proofs and consumes a provider-denied transaction without login.
    fn cancel_external(
        &self,
        input: ExternalCallback<'_>,
    ) -> impl Future<Output = Result<ExternalResult, AdministrationError>> + Send;
    /// Consumes state once, validates upstream proof, then creates a local session or explicit link.
    fn complete_external(
        &self,
        input: ExternalCallback<'_>,
    ) -> impl Future<Output = Result<ExternalResult, AdministrationError>> + Send;
    /// Lists only the authenticated customer's own scoped links.
    fn linked_identities(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<LinkedIdentity>, AdministrationError>> + Send;
    /// Requires recent authentication and preserves another usable method.
    fn unlink_identity(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        link: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
    /// Enrolls the first password only after recent valid external authentication.
    fn enroll_first_password(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        password: identity_core_application::authentication::input::PasswordHash,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
