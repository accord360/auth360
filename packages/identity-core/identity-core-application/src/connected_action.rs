//! Constrained connected action port. No URL, calendar or customer selector is accepted.
use crate::{ports::error::DependencyError, vault::ProviderSecret};
use jiff::Timestamp;
use std::future::Future;
/// Projected busy interval without event contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusyInterval {
    /// Inclusive start.
    pub start: Timestamp,
    /// Exclusive end.
    pub end: Timestamp,
}
/// Fixed primary-calendar read capability, independent of custody and authorization.
pub trait ConnectedActionExecutor: Send + Sync {
    /// Reads only configured scalar fields; unsupported providers fail closed.
    fn read(
        &self,
        _access: &ProviderSecret,
    ) -> impl Future<Output = Result<Vec<(String, String)>, DependencyError>> + Send {
        async { Err(DependencyError::InvalidData) }
    }
    /// Executes only a bounded availability read using a server-held credential.
    fn availability(
        &self,
        access: &ProviderSecret,
        now: Timestamp,
        start: Timestamp,
        end: Timestamp,
    ) -> impl Future<Output = Result<Vec<BusyInterval>, DependencyError>> + Send;
}
/// Shared argument bounds, also checked by the provider before network I/O.
pub fn validate_window(
    now: Timestamp,
    start: Timestamp,
    end: Timestamp,
) -> Result<(), DependencyError> {
    if start < now
        || end <= start
        || end.as_second() - start.as_second() > 86400
        || end.as_second() - now.as_second() > 7 * 86400
    {
        return Err(DependencyError::InvalidData);
    }
    Ok(())
}
