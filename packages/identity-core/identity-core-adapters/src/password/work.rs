//! Nonwaiting shared admission for CPU-bound work on Tokio blocking threads.

use identity_core_application::ports::error::DependencyError;
use std::sync::Arc;
use tokio::{runtime::Handle, sync::Semaphore};

/// Cloneable job budget; permits remain owned by the actual blocking worker.
#[derive(Clone)]
pub(super) struct WorkPool {
    /// Shared capacity, including tasks queued in Tokio's blocking pool.
    pub(super) permits: Arc<Semaphore>,
}

/// Schedules only bounded admitted work and sanitizes runtime/join failures.
impl WorkPool {
    /// Creates a pool from already validated positive concurrency.
    pub(super) fn new(max_jobs: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_jobs)),
        }
    }

    /// Runs one short-lived blocking operation, retaining capacity after cancellation.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, DependencyError> + Send + 'static,
    ) -> Result<T, DependencyError> {
        let handle = Handle::try_current().map_err(|_| DependencyError::Unavailable)?;
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| DependencyError::Unavailable)?;
        handle
            .spawn_blocking(move || {
                // Bind in the worker so dropping the awaiting future cannot free capacity early.
                let _permit = permit;
                work()
            })
            .await
            .map_err(|_| DependencyError::Unavailable)?
    }
}
