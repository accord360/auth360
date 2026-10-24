//! Session snapshots and safe authenticated results.

use crate::authentication::model::IdentityState;
use identity_core_domain::{
    identity::IdentityRef,
    session::{Session, SessionId},
};
use jiff::Timestamp;

/// Session and current owner state loaded consistently by the storage adapter.
#[derive(Debug, Clone)]
pub struct SessionSnapshot {
    /// Session lifecycle metadata, including scoped owner.
    pub session: Session,
    /// Current authoritative identity eligibility and security revision.
    pub identity: IdentityState,
    /// Security revision captured when this session was issued.
    pub issued_security_revision: u64,
}

/// Authentication evidence at validation time, not a grant of product permissions.
/// Protected mutations must recheck current authority in their own transactions.
#[derive(Debug)]
pub struct AuthenticatedSession {
    /// Scoped identity established by successful validation or issuance.
    pub(crate) identity: IdentityRef,
    /// Non-secret record ID.
    pub(crate) session_id: SessionId,
    /// Exclusive expiry; earlier revocation or suspension can invalidate the result.
    pub(crate) expires_at: Timestamp,
}

/// Read-only access to authenticated metadata; no public unchecked constructor.
impl AuthenticatedSession {
    /// Returns the authenticated identity and its scope.
    pub fn identity(&self) -> IdentityRef {
        self.identity
    }
    /// Returns the non-secret session ID.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
    /// Returns the latest possible expiry, subject to earlier invalidation.
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}
