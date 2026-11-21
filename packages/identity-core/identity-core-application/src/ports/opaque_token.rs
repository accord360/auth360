//! Purpose- and identity-bound bearer verifier capabilities.
use crate::{ports::error::DependencyError, session::token::SessionToken};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use std::fmt;

/// Stable cryptographic purpose; products cannot substitute one challenge for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenPurpose {
    /// Online opaque session authentication.
    Session,
    /// New account activation.
    Activation,
    /// Identifier verification.
    Verification,
    /// Password/account recovery.
    Recovery,
    /// Account or membership invitation.
    Invitation,
    /// OAuth rotating refresh secret.
    Refresh,
    /// OAuth one-use authorization code.
    AuthorizationCode,
    /// Confidential application authentication.
    ClientSecret,
    /// Protected asymmetric signing key material.
    SigningKey,
    /// Recoverable upstream provider credentials.
    ProviderSecret,
    /// Browser-bound external authentication transaction.
    ExternalState,
    /// Hosted authorization interaction binding.
    Interaction,
    /// Independent hosted interaction anti-forgery proof.
    InteractionCsrf,
    /// Organization membership invitation.
    OrganizationInvitation,
    /// Management-plane administrator invitation.
    AdministratorInvitation,
    /// Management-plane administrator recovery.
    AdministratorRecovery,
    /// Recoverable connected-service access token.
    ConnectionAccess,
    /// Recoverable connected-service refresh token.
    ConnectionRefresh,
    /// Independent connected-service OAuth client secret.
    ConnectorSecret,
    /// Browser-bound connected-service authorization transaction.
    ConnectionState,
    /// Email proof for password-free passkey onboarding only.
    PasskeySignup,
    /// Email proof paired with a saved offline recovery code only.
    PasskeyRecovery,
    /// Restricted enrollment/management/replacement authority, never a session.
    PasskeyFlow,
    /// Offline code bound to its directory and recovery-kit generation.
    PasskeyRecoveryCode,
    /// Initiating browser binding specific to passkey ceremonies.
    PasskeyBrowser,
    /// Stable fake-credential privacy seed; never disclosed to a browser.
    PasskeyDecoy,
    /// Installation check binding persistent passkey proof custody to its key.
    PasskeyKeyBinding,
    /// Encrypted informational security notice; never an authentication proof.
    PasskeySecurityNotice,
}
/// Trusted context reconstructed by the store, never accepted as token authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenContext {
    /// Management or one application directory.
    pub scope: IdentityScope,
    /// Subject to which the secret belongs.
    pub subject: IdentityId,
    /// Protocol or lifecycle use of the secret.
    pub purpose: TokenPurpose,
}
/// Fixed-size derived value safe to persist, deliberately redacted in diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenVerifier(
    /// Secret-derived storage material, available only by explicit exposure.
    [u8; 32],
);
/// Explicit storage conversion only.
impl TokenVerifier {
    /// Reconstitutes exactly 256 bits of persisted verifier material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Exposes bytes only for persistence/constant-time verification.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
/// No encoded verifier leaks via diagnostic formatting.
impl fmt::Debug for TokenVerifier {
    /// Writes a constant placeholder.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenVerifier([REDACTED])")
    }
}
/// Reusable secure randomness plus purpose-bound keyed verifiers.
pub trait OpaqueTokenProtector: Send + Sync {
    /// Returns a new 256-bit random bearer using the existing redacted input wrapper.
    fn generate(&self) -> Result<SessionToken, DependencyError>;
    /// Derives persistence material under a deployment-owned secret key.
    fn derive(&self, context: TokenContext, token: &SessionToken) -> TokenVerifier;
    /// Compares keyed verifier material in constant time.
    fn verify(&self, context: TokenContext, token: &SessionToken, verifier: &TokenVerifier)
    -> bool;
}
