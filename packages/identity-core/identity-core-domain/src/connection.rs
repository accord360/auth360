//! Credential lifecycle transitions independent of provider transport and product storage.

/// Durable state of one connection credential generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    /// Credentials may be used subject to expiry and current authorization.
    Ready,
    /// A persistent fence owns the sole admitted refresh operation.
    Refreshing {
        /// Unique operation fence; never reuse after an uncertain exchange.
        fence: u64,
    },
    /// Provider rotation may have happened; no automatic old-token replay.
    OutcomeUnknown,
    /// Fresh customer authorization is required.
    ReconnectRequired,
    /// Local use is permanently closed for this generation.
    Disconnected,
}

/// Illegal or stale lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleCredentialTransition;

impl CredentialState {
    /// Claims refresh locally; persistence must compare-and-swap this transition.
    pub fn claim_refresh(self, fence: u64) -> Result<Self, StaleCredentialTransition> {
        if self != Self::Ready {
            return Err(StaleCredentialTransition);
        }
        Ok(Self::Refreshing { fence })
    }
    /// Applies a fenced outcome; disconnected or newer generations reject late results.
    pub fn finish_refresh(
        self,
        fence: u64,
        outcome: RefreshOutcome,
    ) -> Result<Self, StaleCredentialTransition> {
        if self != (Self::Refreshing { fence }) {
            return Err(StaleCredentialTransition);
        }
        Ok(match outcome {
            RefreshOutcome::Succeeded
            | RefreshOutcome::ConfirmedTransientRejection
            | RefreshOutcome::RateLimited => Self::Ready,
            RefreshOutcome::InvalidCredential => Self::ReconnectRequired,
            RefreshOutcome::Uncertain => Self::OutcomeUnknown,
        })
    }
    /// Disconnect always prevents subsequent refresh admission.
    pub fn disconnect(self) -> Self {
        Self::Disconnected
    }
}

/// Provider outcome classification; transport timeouts are uncertain, not safe retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Replacement credentials have been received and validated.
    Succeeded,
    /// Provider explicitly rejected without consuming the credential.
    ConfirmedTransientRejection,
    /// Provider explicitly rejected due to request quota; no exchange was issued.
    RateLimited,
    /// Credential was rejected as expired or revoked.
    InvalidCredential,
    /// Request may have consumed or rotated the credential.
    Uncertain,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uncertain_refresh_cannot_be_reclaimed() {
        let state = CredentialState::Ready.claim_refresh(1).unwrap();
        assert!(state.claim_refresh(2).is_err());
        let unknown = state.finish_refresh(1, RefreshOutcome::Uncertain).unwrap();
        assert!(unknown.claim_refresh(2).is_err());
    }
    #[test]
    fn disconnected_and_wrong_fence_reject_late_success() {
        let state = CredentialState::Ready.claim_refresh(4).unwrap();
        assert!(state.finish_refresh(5, RefreshOutcome::Succeeded).is_err());
        assert!(
            state
                .disconnect()
                .finish_refresh(4, RefreshOutcome::Succeeded)
                .is_err()
        );
    }
}
