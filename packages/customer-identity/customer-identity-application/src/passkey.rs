//! Customer-owned password-free admission and restricted enrollment contracts.
//! WebAuthn verification remains in identity-core; these ports own product policy.

use crate::administration::AdministrationError;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::IdentityDirectoryId;
use std::future::Future;

/// Safe product outcomes; public starts do not expose account existence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomerPasskeyError {
    /// Malformed request or unsupported enrollment transition.
    Invalid,
    /// Missing, foreign, expired or insufficient proof.
    Unauthenticated,
    /// Current policy/state no longer permits the pending transition.
    Conflict,
    /// Required cryptography, persistence or audit is unavailable.
    Unavailable,
    /// Replica-wide attempt capacity is exhausted.
    RateLimited,
}
impl From<AdministrationError> for CustomerPasskeyError {
    /// Hides administrative resource distinctions on public proof operations.
    fn from(value: AdministrationError) -> Self {
        match value {
            AdministrationError::Invalid => Self::Invalid,
            AdministrationError::Conflict => Self::Conflict,
            AdministrationError::Unavailable => Self::Unavailable,
            _ => Self::Unauthenticated,
        }
    }
}

/// Password-free signup intent; no password or implicit credential is permitted.
pub struct RequestPasskeySignup {
    /// Directory resolved by trusted routing.
    pub directory: IdentityDirectoryId,
    /// Required identifier whose control must be verified.
    pub identifier: String,
    /// Customer-owned profile value.
    pub display_name: String,
    /// Initiating browser proof supplied by the trusted BFF.
    pub browser: SessionToken,
}

/// An email proof cannot choose its own lifecycle purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeySignupProof {
    /// Dedicated passkey signup verification email.
    Signup,
    /// Existing administrator invitation for the exact pending recipient.
    Invitation,
}

/// Confirmed native email proof; GET entry alone does not create authority.
pub struct VerifyPasskeySignup {
    /// Trusted directory boundary.
    pub directory: IdentityDirectoryId,
    /// Exact allowed proof kind selected by the endpoint.
    pub kind: PasskeySignupProof,
    /// Email selector and independent one-time secret.
    pub token: SessionToken,
    /// Browser that will own the restricted enrollment transaction.
    pub browser: SessionToken,
}

/// Restricted enrollment receipt, never accepted by normal session resolution.
#[derive(Debug)]
pub struct PasskeyEnrollmentGrant {
    /// One-time flow authority returned only after its verifier/audit commit.
    pub token: SessionToken,
    /// Exclusive expiry in Unix seconds.
    pub expires_at_seconds: i64,
}

/// Browser ceremony options with no restricted grant or server verification state.
pub struct PasskeyRegistrationOptions {
    /// Non-authorizing public selector.
    pub ceremony_id: [u8; 16],
    /// Public WebAuthn options only.
    pub public_options: Vec<u8>,
}

/// A newly committed passkey session, delivered only to trusted server transport.
#[derive(Debug)]
pub struct PasskeyLogin {
    /// Fresh composite bearer; no successful result exists before audit commit.
    pub token: SessionToken,
    /// Exclusive session expiry.
    pub expires_at_seconds: i64,
}

/// Explicit identifier-first customer authentication using shared verification.
pub trait CustomerPasskeyAuthentication: Send + Sync {
    /// Returns padded public options without an account-existence status.
    fn begin(
        &self,
        identifier: String,
    ) -> impl Future<
        Output = Result<
            PasskeyRegistrationOptions,
            identity_core_application::passkey::PasskeyError,
        >,
    > + Send;
    /// Completes one browser-bound challenge; selectors never establish ownership.
    fn complete(
        &self,
        ceremony: [u8; 16],
        credential_id: Vec<u8>,
        response: identity_core_application::passkey::CredentialResponse,
    ) -> impl Future<Output = Result<PasskeyLogin, identity_core_application::passkey::PasskeyError>>
    + Send;
}

/// Newly staged credential and one-time offline recovery material, delivered only
/// to the trusted product/BFF and rendered outside application hydration.
#[derive(Debug)]
pub struct StagedPasskey {
    /// Rotated restricted authority for the kit acknowledgment step only.
    pub grant: PasskeyEnrollmentGrant,
    /// Newly generated recovery codes; never persisted or retrievable in plaintext.
    pub recovery_codes: Vec<SessionToken>,
}

/// Restricted registration and recovery-kit confirmation, separate from normal
/// account/session authority. Implementations bind the caller's grant and browser.
pub trait CustomerPasskeyRegistration: Send + Sync {
    /// Begins only a currently authorized enrollment and persists server state.
    fn begin(
        &self,
        name: customer_identity_domain::passkey::PasskeyName,
    ) -> impl Future<
        Output = Result<
            PasskeyRegistrationOptions,
            identity_core_application::passkey::PasskeyError,
        >,
    > + Send;
    /// Verifies and stages a credential/kit atomically; returns new secrets once.
    fn complete(
        &self,
        ceremony: [u8; 16],
        response: identity_core_application::passkey::CredentialResponse,
    ) -> impl Future<
        Output = Result<StagedPasskey, identity_core_application::passkey::PasskeyError>,
    > + Send;
    /// Acknowledges the saved kit, activates the credential and invalidates old
    /// authority as required. Returns no normal authenticated session.
    fn confirm(
        &self,
        saved: bool,
    ) -> impl Future<Output = Result<(), identity_core_application::passkey::PasskeyError>> + Send;
}

/// Atomic product admission, independent of HTTP, SQL and WebAuthn vendor types.
pub trait CustomerPasskeySignup: Send + Sync {
    /// Applies current admission/configuration/limiting policy and queues a scoped
    /// verification email. Unknown/duplicate/disallowed starts share `Ok(())`.
    fn request(
        &self,
        input: RequestPasskeySignup,
    ) -> impl Future<Output = Result<(), CustomerPasskeyError>> + Send;
    /// Consumes only the intended email/invitation proof, rechecks current policy,
    /// binds restricted enrollment to this browser and audits atomically. It never
    /// activates an identity, enrolls a credential or returns a normal session.
    fn verify(
        &self,
        input: VerifyPasskeySignup,
    ) -> impl Future<Output = Result<PasskeyEnrollmentGrant, CustomerPasskeyError>> + Send;
}

/// Offline-code proof and existing-email delivery request; no account authority.
pub struct RequestPasskeyRecovery {
    /// Trusted route directory.
    pub directory: IdentityDirectoryId,
    /// Existing account identifier.
    pub identifier: String,
    /// One unspent offline code, never logged or placed in a URL.
    pub code: SessionToken,
    /// Initiating browser proof held by the BFF.
    pub browser: SessionToken,
}
/// Confirmed existing-email proof for a previously code-authorized transaction.
pub struct VerifyPasskeyRecovery {
    /// Trusted route directory.
    pub directory: IdentityDirectoryId,
    /// Dedicated single-use email proof.
    pub token: SessionToken,
    /// The same browser that submitted the saved code.
    pub browser: SessionToken,
}
/// Lost-all-passkey recovery grants replacement authority only, never a session.
pub trait CustomerPasskeyRecovery: Send + Sync {
    /// Uniform public response; queue mail only for a current unspent valid code.
    fn request(
        &self,
        input: RequestPasskeyRecovery,
    ) -> impl Future<Output = Result<(), CustomerPasskeyError>> + Send;
    /// Atomically verifies both proofs, spends the code and creates an expiring
    /// replacement-only grant. No credential/session is replaced in this step.
    fn verify(
        &self,
        input: VerifyPasskeyRecovery,
    ) -> impl Future<Output = Result<PasskeyEnrollmentGrant, CustomerPasskeyError>> + Send;
}

/// First-passkey enrollment for an existing password account. The current session
/// selects the owner; the separately submitted current password proves freshness.
pub trait CustomerPasskeyPasswordEnrollment: Send + Sync {
    /// Verifies outside the security transaction, then rechecks the exact current
    /// credential, actor and policy before issuing restricted enrollment authority.
    fn authorize(
        &self,
        password: identity_core_application::authentication::input::Password,
    ) -> impl Future<Output = Result<PasskeyEnrollmentGrant, CustomerPasskeyError>> + Send;
}

/// Restricted flow plus an independent upstream browser transaction. The BFF
/// retains the grant; only the redirect and its own proof cookie leave the API.
pub struct ExternalPasskeyEnrollment {
    /// Still unauthorized until the matching fresh upstream callback succeeds.
    pub grant: PasskeyEnrollmentGrant,
    /// Existing OIDC state/nonce/PKCE transaction transport.
    pub redirect: crate::federation::ExternalRedirect,
}

/// Action-bound external-only first enrollment without adding a password.
pub trait CustomerPasskeyExternalEnrollment: Send + Sync {
    /// Reauthenticates an already-linked provider and exact local owner. A normal
    /// external login callback can never authorize this pending enrollment.
    fn start(
        &self,
        provider: identity_core_domain::identity::IdentityId,
    ) -> impl Future<Output = Result<ExternalPasskeyEnrollment, CustomerPasskeyError>> + Send;
}

/// Own-account mutation chosen before the fresh verification challenge is issued.
pub enum PasskeyAction {
    /// Add a second authenticator using an existing UV passkey proof.
    AddBackup,
    /// Rename one current owned credential at its expected security generation.
    Rename {
        /// Scoped credential selector.
        id: [u8; 16],
        /// Expected security generation.
        revision: u64,
        /// New safe display label.
        name: customer_identity_domain::passkey::PasskeyName,
    },
    /// Remove one owned credential without losing the last permitted method.
    Remove {
        /// Scoped credential selector.
        id: [u8; 16],
        /// Expected security generation.
        revision: u64,
    },
    /// Replace all offline recovery codes; plaintext is returned exactly once.
    RotateRecoveryKit,
}
/// Safe credential metadata; no key material, proof or recovery code is included.
pub struct OwnPasskey {
    /// Directory-local credential selector.
    pub id: [u8; 16],
    /// Optimistic security generation.
    pub revision: u64,
    /// Owner's safe display name.
    pub name: String,
    /// Capability to be backed up, not a claim about any particular provider/device.
    pub backup_eligible: bool,
    /// Latest signed backup state, not independently verified cloud storage status.
    pub backed_up: bool,
    /// Most recent accepted assertion in Unix seconds.
    pub last_used_at_seconds: Option<i64>,
}
/// Result of a consumed target-bound management assertion; never a normal session.
pub enum PasskeyManagementResult {
    /// Credential operation committed.
    Completed,
    /// Restricted backup-registration authority.
    Enrollment(PasskeyEnrollmentGrant),
    /// Newly rotated offline codes, shown once after old kit revocation commits.
    RecoveryCodes(Vec<SessionToken>),
}
