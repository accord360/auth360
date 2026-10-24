//! Explicit secret access and redacted debug formatting for bearer session input.

use std::fmt;

/// A secret bearer token presented by a caller.
///
/// Possession of this value may allow authentication.
/// Do not log it or include it in error messages.
pub struct SessionToken(
    /// Original bearer input; accessible only through explicit secret exposure.
    String,
);

/// Failure to construct a session-token input wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTokenError {
    /// The supplied string has zero bytes.
    Empty,
    /// Input exceeds the accepted 4096-byte limit.
    TooLong,
}

/// Wraps bearer input without verifying its authenticity.
impl SessionToken {
    /// Wraps a nonempty string, preserving its bytes without trimming.
    ///
    /// Enforces a 4096-byte limit but does not validate format or authenticate.
    /// The backing string is not guaranteed to be erased on drop.
    ///
    /// # Errors
    /// Returns [`SessionTokenError::Empty`] for empty input or
    /// [`SessionTokenError::TooLong`] for more than 4096 bytes.
    pub fn new(value: String) -> Result<Self, SessionTokenError> {
        if value.is_empty() {
            return Err(SessionTokenError::Empty);
        }

        if value.len() > 4096 {
            return Err(SessionTokenError::TooLong);
        }
        Ok(Self(value))
    }

    /// Explicit access for verification.
    /// The returned value must not be logged or placed in error messages.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

/// Redacts token contents during debug formatting.
impl fmt::Debug for SessionToken {
    /// Writes only a fixed redacted placeholder, never token contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken([REDACTED])")
    }
}

/// Formats construction failures without including the submitted token.
impl fmt::Display for SessionTokenError {
    /// Writes the reason token construction failed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "session token cannot be empty"),
            Self::TooLong => write!(f, "session token exceeds its byte limit"),
        }
    }
}

/// Supports standard propagation of token construction errors.
impl std::error::Error for SessionTokenError {}
