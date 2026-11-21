//! Sanitized infrastructure failures crossing application ports.

/// A dependency could not provide trustworthy data or complete its operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DependencyError {
    /// Required service or storage is unavailable.
    #[error("required dependency unavailable")]
    Unavailable,
    /// Stored data or generated material violates the port contract.
    #[error("dependency returned invalid data")]
    InvalidData,
}
