//! Storage snapshots and configured session lifetime for password authentication.

use super::input::PasswordHash;
use identity_core_domain::{credential::Credential, identity::IdentityRef};
use jiff::{SignedDuration, Timestamp};

/// Current authentication state loaded from authoritative product storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityState {
    /// Identity whose state is being reported; must match the credential/session.
    pub identity: IdentityRef,
    /// Whether the product currently permits authentication.
    pub eligible: bool,
    /// Monotonically changed whenever existing sessions must become invalid.
    /// Never reset or reuse revision values after a security change.
    pub security_revision: u64,
}

/// Password credential and policy from one consistent scoped storage snapshot.
#[derive(Debug)]
pub struct PasswordSnapshot {
    /// Credential ownership and lifecycle metadata.
    pub credential: Credential,
    /// Encoded hash, never a plaintext password.
    pub hash: PasswordHash,
    /// Changed on any credential update, including replacement or revocation.
    pub credential_revision: u64,
    /// Current identity eligibility and security revision.
    pub identity: IdentityState,
    /// True only if password evidence alone satisfies the configured policy.
    pub password_sufficient: bool,
    /// Changed on every relevant policy change, even if later reverted.
    pub policy_revision: u64,
}

/// Immutable lifetime configured by the composition root, not by login callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLifetime(
    /// Positive number of elapsed seconds, capped at thirty days.
    i64,
);

/// Invalid lifetime configuration or unrepresentable timestamp arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LifetimeError {
    /// The duration is outside the allowed positive range.
    #[error("session lifetime must be between 1 and 2592000 seconds")]
    Invalid,
    /// The computed expiry exceeds the timestamp representation.
    #[error("session expiry is not representable")]
    Overflow,
}

/// Constructs and applies fixed elapsed durations without calendar arithmetic.
impl SessionLifetime {
    /// Largest configured lifetime: thirty elapsed days.
    pub const MAX_SECONDS: i64 = 30 * 24 * 60 * 60;

    /// Validates a configured duration in elapsed seconds.
    ///
    /// # Errors
    /// Returns [`LifetimeError::Invalid`] outside `1..=MAX_SECONDS`.
    pub fn from_seconds(seconds: i64) -> Result<Self, LifetimeError> {
        if !(1..=Self::MAX_SECONDS).contains(&seconds) {
            return Err(LifetimeError::Invalid);
        }
        Ok(Self(seconds))
    }

    /// Calculates the exclusive expiry from the issuance timestamp.
    ///
    /// # Errors
    /// Returns [`LifetimeError::Overflow`] if the timestamp cannot be represented.
    pub fn expires_at(self, issued_at: Timestamp) -> Result<Timestamp, LifetimeError> {
        issued_at
            .checked_add(SignedDuration::from_secs(self.0))
            .map_err(|_| LifetimeError::Overflow)
    }
}
