//! Transport-independent session-validation failure descriptions.

use std::fmt;

/// Reasons a session-validation workflow cannot establish an identity.
///
/// Transport adapters choose safe public responses; variants carry no secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidateSessionError {
    /// Missing, expired, revoked, or otherwise unusable session.
    InvalidSession,

    /// The identity is no longer permitted to authenticate.
    IdentityNotEligible,

    /// A required dependency could not complete the operation.
    Unavailable,
}

/// Formats validation failures without transport status codes or secret data.
impl fmt::Display for ValidateSessionError {
    /// Writes a safe human-readable failure description.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSession => {
                write!(f, "session is invalid")
            }
            Self::IdentityNotEligible => {
                write!(f, "identity is not eligible to authenticate")
            }
            Self::Unavailable => {
                write!(f, "session validation is unavailable")
            }
        }
    }
}

/// Supports standard propagation of session-validation failures.
impl std::error::Error for ValidateSessionError {}
