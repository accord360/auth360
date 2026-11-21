//! Own-account workflows; identity-plane authority is always rechecked atomically.
use crate::administration::AdministrationError;
use identity_core_application::{
    authentication::input::{Password, PasswordHash},
    ports::authentication::{PasswordEnrollment, PasswordVerifier},
    session::token::SessionToken,
};
use identity_core_domain::{
    identity::{IdentityRef, IdentityScope},
    session::SessionId,
};
use std::future::Future;

/// Safe account projection, never a credential or an authorization grant.
pub struct AccountProfile {
    /// Scoped current identity.
    pub identity: IdentityRef,
    /// Human-readable profile value.
    pub display_name: String,
    /// Verified/administrator login identifier.
    pub identifier: String,
    /// Optimistic account revision.
    pub revision: u64,
}
/// Safe session metadata for an authenticated owner.
pub struct OwnSession {
    /// Public selector, not the bearer secret.
    pub id: SessionId,
    /// Inclusive issuance second.
    pub issued_at: i64,
    /// Exclusive expiry second.
    pub expires_at: i64,
    /// Explicit revocation state.
    pub revoked: bool,
    /// Session mutation revision.
    pub revision: u64,
}
/// Consistent credential state for reauthentication before expensive hashing.
pub struct OwnPassword {
    /// Owner resolved from a currently valid actor token.
    pub identity: IdentityRef,
    /// Exact current PHC, deliberately redacted.
    pub hash: PasswordHash,
    /// Credential revision rechecked at commit.
    pub revision: u64,
}
/// Capability-specific own-account reads and atomic mutations.
pub trait AccountOperations: Send + Sync {
    /// Resolve current session, reject unrotated initial credentials, and return profile.
    fn profile(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> impl Future<Output = Result<AccountProfile, AdministrationError>> + Send;
    /// Recheck current session/revision and commit profile plus audit together.
    fn update_profile(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        revision: u64,
        name: String,
    ) -> impl Future<Output = Result<AccountProfile, AdministrationError>> + Send;
    /// Read current credential using a valid actor session; rotation-restricted sessions allowed.
    fn own_password(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> impl Future<Output = Result<OwnPassword, AdministrationError>> + Send;
    /// Recheck actor and original credential revision; replace hash, clear initial-rotation
    /// restriction, bump security revision and invalidate sessions atomically with audit.
    fn replace_password(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        revision: u64,
        hash: &PasswordHash,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
    /// Bounded keyset page containing only the current owner's sessions.
    fn sessions(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        after: Option<SessionId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<OwnSession>, AdministrationError>> + Send;
    /// Recheck actor, target ownership and revision; commit revocation and audit atomically.
    fn revoke(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        target: Option<SessionId>,
        revision: Option<u64>,
    ) -> impl Future<
        Output = Result<
            identity_core_application::ports::session::RevocationOutcome,
            AdministrationError,
        >,
    > + Send;
}
/// Password replacement uses narrow hash/verification and atomic persistence ports.
pub struct ChangePassword<'a, S, P> {
    /// Account store, separate from cryptographic execution.
    store: &'a S,
    /// Shared bounded password capability.
    passwords: &'a P,
}
/// No SQL or runtime types enter this workflow.
impl<'a, S: AccountOperations, P: PasswordVerifier + PasswordEnrollment> ChangePassword<'a, S, P> {
    /// Injects the selected persistence and password mechanisms.
    pub fn new(store: &'a S, passwords: &'a P) -> Self {
        Self { store, passwords }
    }
    /// Reauthenticates exact old bytes and enrolls a new password before atomic commit.
    pub async fn execute(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        current: &Password,
        new: &Password,
    ) -> Result<(), AdministrationError> {
        if new.expose_secret().chars().count() < 12 {
            return Err(AdministrationError::Invalid);
        }
        let existing = self.store.own_password(scope, token).await?;
        if !self
            .passwords
            .verify(current, &existing.hash)
            .await
            .map_err(|_| AdministrationError::Unavailable)?
        {
            return Err(AdministrationError::Unauthenticated);
        }
        let hash = self
            .passwords
            .hash(new)
            .await
            .map_err(|_| AdministrationError::Unavailable)?;
        self.store
            .replace_password(scope, token, existing.revision, &hash)
            .await
    }
}
