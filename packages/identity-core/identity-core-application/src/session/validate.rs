//! Scoped session validation through a read port and injected clock.

use super::{error::ValidateSessionError, model::AuthenticatedSession, token::SessionToken};
use crate::ports::{clock::Clock, session::SessionReader};
use identity_core_domain::identity::IdentityScope;

/// Establishes session authentication from current scoped storage state.
pub struct ValidateSession<'a, S, C> {
    /// Consistent session/identity reader.
    store: &'a S,
    /// Time source, read after storage to account for lookup delay.
    clock: &'a C,
}

/// Session validation with only its required capabilities.
impl<'a, S: SessionReader, C: Clock> ValidateSession<'a, S, C> {
    /// Injects the reader and clock without selecting infrastructure.
    pub fn new(store: &'a S, clock: &'a C) -> Self {
        Self { store, clock }
    }

    /// Validates a bearer token within a trusted scope.
    ///
    /// # Errors
    /// Rejects missing, foreign, revoked, expired or stale sessions, ineligible
    /// identities, and dependency failures. No product permissions are granted.
    pub async fn execute(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> Result<AuthenticatedSession, ValidateSessionError> {
        let snapshot = self
            .store
            .find_session(scope, token)
            .await
            .map_err(|_| ValidateSessionError::Unavailable)?
            .ok_or(ValidateSessionError::InvalidSession)?;
        let session = snapshot.session;
        if session.owner().scope() != scope
            || snapshot.identity.identity != session.owner()
            || snapshot.issued_security_revision != snapshot.identity.security_revision
            || snapshot.current_evidence != Some(session.evidence())
            || !session.is_valid_at(self.clock.now())
        {
            return Err(ValidateSessionError::InvalidSession);
        }
        if !snapshot.identity.eligible {
            return Err(ValidateSessionError::IdentityNotEligible);
        }
        Ok(AuthenticatedSession {
            identity: session.owner(),
            session_id: session.id(),
            expires_at: session.expires_at(),
            evidence: session.evidence(),
        })
    }
}
