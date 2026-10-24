//! Bounded authentication inputs with deliberate secret access.

use std::fmt;

/// Input validation failures without submitted values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    /// Empty input is not accepted.
    #[error("input cannot be empty")]
    Empty,
    /// The encoded byte length exceeds the type's limit.
    #[error("input exceeds its byte limit")]
    TooLong,
}

/// Checks byte limits without trimming or normalizing input.
fn validate(value: &str, max: usize) -> Result<(), InputError> {
    if value.is_empty() {
        return Err(InputError::Empty);
    }
    if value.len() > max {
        return Err(InputError::TooLong);
    }
    Ok(())
}

/// A scoped login lookup value; normalization is product-owned.
///
/// Debug output is redacted. Values are preserved exactly and are not zeroized.
pub struct LoginIdentifier(
    /// Original bounded input, deliberately not serializable or implicitly cloned.
    String,
);

/// Validated construction and deliberate access to the original value.
impl LoginIdentifier {
    /// Maximum accepted UTF-8 byte length.
    pub const MAX_BYTES: usize = 1024;

    /// Preserves a nonempty input within the byte limit.
    ///
    /// # Errors
    /// Returns [`InputError`] for empty or oversized input.
    pub fn new(value: String) -> Result<Self, InputError> {
        validate(&value, Self::MAX_BYTES)?;
        Ok(Self(value))
    }

    /// Borrows the original value; never log secret or personal input.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Avoids accidental input disclosure in composite debug output.
impl fmt::Debug for LoginIdentifier {
    /// Writes only the type name and a redaction marker.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginIdentifier([REDACTED])")
    }
}

/// A trusted rate-limit source bucket resolved by the backend, not a request body.
///
/// Debug output is redacted. Values are preserved exactly and are not zeroized.
pub struct AttemptSource(
    /// Original bounded input, deliberately not serializable or implicitly cloned.
    String,
);

/// Validated construction and deliberate access to the original value.
impl AttemptSource {
    /// Maximum accepted UTF-8 byte length.
    pub const MAX_BYTES: usize = 1024;

    /// Preserves a nonempty input within the byte limit.
    ///
    /// # Errors
    /// Returns [`InputError`] for empty or oversized input.
    pub fn new(value: String) -> Result<Self, InputError> {
        validate(&value, Self::MAX_BYTES)?;
        Ok(Self(value))
    }

    /// Borrows the original value; never log secret or personal input.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Avoids accidental input disclosure in composite debug output.
impl fmt::Debug for AttemptSource {
    /// Writes only the type name and a redaction marker.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttemptSource([REDACTED])")
    }
}

/// A submitted password; no authentication or entropy claim is made.
///
/// Debug output is redacted. Values are preserved exactly and are not zeroized.
pub struct Password(
    /// Original bounded input, deliberately not serializable or implicitly cloned.
    String,
);

/// Validated construction and deliberate access to the original value.
impl Password {
    /// Maximum accepted UTF-8 byte length.
    pub const MAX_BYTES: usize = 1024;

    /// Preserves a nonempty input within the byte limit.
    ///
    /// # Errors
    /// Returns [`InputError`] for empty or oversized input.
    pub fn new(value: String) -> Result<Self, InputError> {
        validate(&value, Self::MAX_BYTES)?;
        Ok(Self(value))
    }

    /// Borrows the original value; never log secret or personal input.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

/// Avoids accidental input disclosure in composite debug output.
impl fmt::Debug for Password {
    /// Writes only the type name and a redaction marker.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password([REDACTED])")
    }
}

/// Encoded verification material supplied by a trusted storage adapter.
///
/// Debug output is redacted. Values are preserved exactly and are not zeroized.
pub struct PasswordHash(
    /// Original bounded input, deliberately not serializable or implicitly cloned.
    String,
);

/// Validated construction and deliberate access to the original value.
impl PasswordHash {
    /// Maximum accepted UTF-8 byte length.
    pub const MAX_BYTES: usize = 4096;

    /// Preserves a nonempty input within the byte limit.
    ///
    /// # Errors
    /// Returns [`InputError`] for empty or oversized input.
    pub fn new(value: String) -> Result<Self, InputError> {
        validate(&value, Self::MAX_BYTES)?;
        Ok(Self(value))
    }

    /// Borrows the original value; never log secret or personal input.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

/// Avoids accidental input disclosure in composite debug output.
impl fmt::Debug for PasswordHash {
    /// Writes only the type name and a redaction marker.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash([REDACTED])")
    }
}
