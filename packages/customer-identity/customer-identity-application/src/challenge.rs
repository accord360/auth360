//! Atomic challenge capabilities; transport never receives queued bearer secrets.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::challenge::ChallengePurpose;
use identity_core_application::{
    authentication::input::PasswordHash, session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;

/// Safe durable-delivery receipt containing no bearer or plaintext payload.
pub struct ChallengeReceipt {
    /// Non-secret record selector, useless without its independently random bearer.
    pub id: IdentityId,
    /// Database-derived expiration time in Unix seconds.
    pub expires_at_seconds: i64,
}
/// Purpose-specific atomic completion inputs; password hashes remain redacted.
pub struct CompleteChallenge {
    /// Directory selected by the trusted route.
    pub directory: IdentityDirectoryId,
    /// Expected purpose selected by the workflow, never inferred from a bearer.
    pub purpose: ChallengePurpose,
    /// Untrusted record selector plus random bearer, validated against stored context.
    pub token: SessionToken,
    /// Required for enrollment/recovery and forbidden for verification-only completion.
    pub password: Option<PasswordHash>,
}
/// Persistent single-use challenge and durable delivery boundary.
pub trait CustomerChallenges: Send + Sync {
    /// Recheck current users.write authority, account revision and eligibility;
    /// invalidate earlier same-purpose challenges and enqueue encrypted delivery atomically.
    fn issue(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        user: IdentityId,
        revision: u64,
        purpose: ChallengePurpose,
    ) -> impl Future<Output = Result<ChallengeReceipt, AdministrationError>> + Send;
    /// Consume only the correct unexpired proof; account/credential/security/audit
    /// changes share the transaction so failure leaves the proof unconsumed.
    fn complete(
        &self,
        input: CompleteChallenge,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
