//! Bounded maintenance capability, independent of runtime scheduling and persistence technology.
use crate::Unavailable;
use std::future::Future;
/// One bounded retention pass, never an unbounded table sweep.
pub trait Cleanup: Send + Sync {
    /// Purges expired secrets and obsolete protocol evidence without removing live replay protection.
    fn cleanup(&self) -> impl Future<Output = Result<(), Unavailable>> + Send;
}
