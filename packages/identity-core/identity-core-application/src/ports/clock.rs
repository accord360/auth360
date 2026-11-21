//! Time source abstraction for deterministic application orchestration.

use jiff::Timestamp;

/// Supplies the current time to application use cases.
pub trait Clock {
    /// Returns the current wall-clock instant.
    ///
    /// Implementations need not be monotonic; tests can return a fixed instant.
    fn now(&self) -> Timestamp;
}
