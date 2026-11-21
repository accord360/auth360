//! Capability-specific ports for password authentication and atomic issuance.

use super::error::DependencyError;
use crate::{
    authentication::{
        input::{AttemptSource, LoginIdentifier, Password, PasswordHash},
        model::PasswordSnapshot,
    },
    session::token::SessionToken,
};
use identity_core_domain::{
    credential::CredentialId,
    identity::IdentityScope,
    session::{Session, SessionId},
};
use std::future::Future;

/// Reads credential snapshots; implementations must apply product identifier
/// normalization consistently with the limiter and constrain every lookup by scope.
pub trait CredentialReader {
    /// Loads credential, identity and policy state from one consistent snapshot.
    fn find_password(
        &self,
        scope: IdentityScope,
        login: &LoginIdentifier,
    ) -> impl Future<Output = Result<Option<PasswordSnapshot>, DependencyError>> + Send;
}

/// Verifies password material without exposing hashes or passwords to logs.
/// Implementations must bound encoded hash parameters and CPU/memory work, offload
/// expensive hashing from async executor threads, and reject malformed hashes.
pub trait PasswordVerifier {
    /// Verifies a supported encoded hash; mismatch is `Ok(false)`, not a failure.
    fn verify(
        &self,
        password: &Password,
        hash: &PasswordHash,
    ) -> impl Future<Output = Result<bool, DependencyError>> + Send;
    /// Performs comparable bounded verification for absent accounts. Never use a
    /// no-op implementation; this mitigates obvious timing differences, not all timing leaks.
    fn verify_dummy(
        &self,
        password: &Password,
    ) -> impl Future<Output = Result<(), DependencyError>> + Send;
}

/// Failure to consume an authentication-attempt allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttemptError {
    /// The request exceeds configured limits.
    #[error("authentication attempt limit reached")]
    Denied,
    /// The required limiter cannot safely decide.
    #[error("authentication attempt limiter unavailable")]
    Unavailable,
}

/// Atomically consumes capacity in deployment/scope, canonical identifier and
/// trusted source buckets before expensive work. Aliases must not bypass limits.
/// Implementations need bounded state and multi-instance coordination as applicable.
pub trait AttemptLimiter {
    /// Consumes an attempt or denies it; dependency failures never fail open.
    fn consume(
        &self,
        scope: IdentityScope,
        login: &LoginIdentifier,
        source: &AttemptSource,
    ) -> impl Future<Output = Result<(), AttemptError>> + Send;
}

/// A newly generated session identifier and bearer secret, not yet persisted.
#[derive(Debug)]
pub struct SessionMaterial {
    /// Non-secret unique record identifier.
    pub id: SessionId,
    /// Fresh cryptographically secure bearer token, never derived from the ID.
    pub token: SessionToken,
}

/// Generates fresh session material. Production adapters must use a CSPRNG and
/// at least 256 bits of independent token entropy, without predictable fallback.
pub trait SessionTokenFactory {
    /// Generates material or returns an operational failure.
    fn generate(&self) -> Result<SessionMaterial, DependencyError>;
}

/// Conditional issuance request; all expected revisions came from the verified snapshot.
#[derive(Debug)]
pub struct IssueSession<'a> {
    /// Session metadata to persist, including scoped owner and validity interval.
    pub session: &'a Session,
    /// Bearer value used only to derive a stored verifier; never persist plaintext.
    pub token: &'a SessionToken,
    /// Credential successfully verified by the application.
    pub credential_id: CredentialId,
    /// Expected current credential revision.
    pub credential_revision: u64,
    /// Expected identity security revision, also recorded on the session.
    pub security_revision: u64,
    /// Expected authentication-policy revision.
    pub policy_revision: u64,
}

/// Conditional issuance failures without storage-specific diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    /// Ownership, revisions, eligibility, policy or lifetime no longer permit issuance.
    #[error("authentication state changed")]
    Rejected,
    /// Transaction or audit persistence failed; commit outcome may be unknown.
    #[error("session issuance unavailable")]
    Unavailable,
}

/// Commits session and audit atomically. In one transaction, recheck scoped
/// credential ownership, active status, eligibility, password-only policy and all
/// expected revisions. Check current transaction time against session lifetime;
/// persist only the token verifier and enforce unique IDs/verifiers. Record actor
/// attribution in the same plane. Reject collisions without overwriting records.
/// No password hashing or external requests may occur inside this transaction.
pub trait SessionIssuer {
    /// Commits both session and audit, or rolls back both on a known failure.
    /// An ambiguous commit failure must return Unavailable, never success.
    fn issue(
        &self,
        request: IssueSession<'_>,
    ) -> impl Future<Output = Result<(), IssueError>> + Send;
}

/// Enrolls a password with the same exact bounded profile used for verification.
/// Policy (length, reuse and permitted methods) remains owned by the product.
pub trait PasswordEnrollment {
    /// Generates a fresh cryptographic salt and returns a redacted persisted PHC.
    fn hash(
        &self,
        password: &Password,
    ) -> impl Future<Output = Result<PasswordHash, DependencyError>> + Send;
}
