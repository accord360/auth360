//! Self-service revocation delegated to one atomic authority/mutation port.

use super::token::SessionToken;
use crate::ports::{
    clock::Clock,
    session::{RevocationOutcome, RevokeError, RevokeSession, SessionRevoker},
};
use identity_core_domain::{identity::IdentityScope, session::SessionId};

/// Coordinates self-service revocation without a separate racy authorization read.
pub struct RevokeOwnSession<'a, S, C> {
    /// Store that checks authority and commits revocation/audit atomically.
    store: &'a S,
    /// Supplies observation time; the store also checks current transaction time.
    clock: &'a C,
}

/// Revocation requires only the revocation port and a clock.
impl<'a, S: SessionRevoker, C: Clock> RevokeOwnSession<'a, S, C> {
    /// Injects atomic revocation storage and the time source.
    pub fn new(store: &'a S, clock: &'a C) -> Self {
        Self { store, clock }
    }

    /// Revokes an owned target, including the acting session itself.
    ///
    /// # Errors
    /// Returns invalid-actor, indistinguishable absent/foreign-target, or
    /// persistence failure outcomes from the atomic store contract.
    pub async fn execute(
        &self,
        scope: IdentityScope,
        actor_token: &SessionToken,
        target: SessionId,
    ) -> Result<RevocationOutcome, RevokeError> {
        self.store
            .revoke(RevokeSession {
                scope,
                actor_token,
                target,
                observed_at: self.clock.now(),
            })
            .await
    }
}
