//! Separate read and transactional revocation capabilities for sessions.

use super::error::DependencyError;
use crate::session::{model::SessionSnapshot, token::SessionToken};
use identity_core_domain::{identity::IdentityScope, session::SessionId};
use jiff::Timestamp;
use std::future::Future;

/// Resolves a scoped token verifier and reads session/current identity together.
/// Must never look up by record ID as proof of authentication, log the token,
/// persist plaintext bearer values, or return a stale cached identity revision.
pub trait SessionReader {
    /// Returns a consistent session/identity snapshot, or None for no match.
    fn find_session(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> impl Future<Output = Result<Option<SessionSnapshot>, DependencyError>> + Send;
}

/// A self-service revocation request, authenticated by its acting bearer token.
#[derive(Debug)]
pub struct RevokeSession<'a> {
    /// Trusted deployment-local identity boundary.
    pub scope: IdentityScope,
    /// Current actor secret; an IdentityRef alone is insufficient authority.
    pub actor_token: &'a SessionToken,
    /// Target record; must belong to the same scoped identity as the actor.
    pub target: SessionId,
    /// Application observation time. Also recheck time within the transaction
    /// after acquiring locks so a delayed request cannot use an expired actor.
    pub observed_at: Timestamp,
}

/// Distinguishes a new state transition from an idempotent no-op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationOutcome {
    /// Target changed to revoked and an audit event was committed.
    Revoked,
    /// A valid actor targeted its already-revoked session; no extra audit was added.
    AlreadyRevoked,
}

/// Sanitized revocation failures; missing and foreign targets share one outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevokeError {
    /// Acting session is missing, stale, expired, revoked or belongs to an ineligible identity.
    #[error("invalid acting session")]
    InvalidActor,
    /// Target is absent or does not belong to the actor in this scope.
    #[error("target session unavailable")]
    TargetUnavailable,
    /// Persistence or audit could not commit successfully.
    #[error("session revocation unavailable")]
    Unavailable,
}

/// Authorizes and revokes in a single transaction. Recheck acting session scope,
/// owner eligibility/security revision, revocation and current lifetime under
/// the same serialization boundary as target ownership, mutation and audit.
/// Allow self-revocation; repeated calls need a still-valid acting session.
/// Never emit a second audit event for an already-revoked target. Storage errors
/// roll back mutation and audit together; no cross-plane attribution is allowed.
pub trait SessionRevoker {
    /// Atomically validates the actor and revokes an owned target session.
    fn revoke(
        &self,
        request: RevokeSession<'_>,
    ) -> impl Future<Output = Result<RevocationOutcome, RevokeError>> + Send;
}
