//! Validated Argon2 profile and aggregate admission limits.

use argon2::{Algorithm, Argon2, Params, Version};

/// One accepted Argon2id v19 profile with a shared concurrency budget.
///
/// The memory budget covers Argon2 working memory, not total process RSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Config {
    /// Memory per job in KiB.
    memory_kib: u32,
    /// Number of passes through memory.
    iterations: u32,
    /// Number of Argon2 lanes, not the number of admitted requests.
    parallelism: u32,
    /// Maximum jobs admitted by a verifier and all of its clones.
    max_jobs: usize,
}

/// Configuration rejected before any expensive hashing work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Costs are outside supported ranges or violate Argon2 constraints.
    #[error("unsupported Argon2 cost parameters")]
    InvalidProfile,
    /// Zero concurrency, overflow or aggregate working memory above 256 MiB.
    #[error("invalid Argon2 concurrency or memory budget")]
    InvalidBudget,
}

/// Fixed safe defaults for the initial profile; deployments must size resources.
impl Default for Argon2Config {
    /// Uses 19456 KiB, two iterations, one lane and two in-flight jobs.
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
            max_jobs: 2,
        }
    }
}

/// Validates costs and provides read-only configuration for integration.
impl Argon2Config {
    /// Maximum aggregate Argon2 working memory per shared verifier, in KiB.
    pub const MAX_WORKING_MEMORY_KIB: usize = 262_144;

    /// Constructs one supported exact profile and admission budget.
    ///
    /// # Errors
    /// Rejects memory outside 19456..=65536 KiB, iterations outside 2..=4,
    /// lanes outside 1..=4, zero concurrency, arithmetic overflow or aggregate
    /// working memory exceeding 256 MiB. Salt/output sizes are fixed at 16/32 bytes.
    pub fn new(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        max_jobs: usize,
    ) -> Result<Self, ConfigError> {
        if !(19_456..=65_536).contains(&memory_kib)
            || !(2..=4).contains(&iterations)
            || !(1..=4).contains(&parallelism)
        {
            return Err(ConfigError::InvalidProfile);
        }
        Params::new(memory_kib, iterations, parallelism, Some(32))
            .map_err(|_| ConfigError::InvalidProfile)?;
        let total = (memory_kib as usize)
            .checked_mul(max_jobs)
            .ok_or(ConfigError::InvalidBudget)?;
        if max_jobs == 0 || total > Self::MAX_WORKING_MEMORY_KIB {
            return Err(ConfigError::InvalidBudget);
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
            max_jobs,
        })
    }

    /// Memory cost per admitted job, in KiB.
    pub fn memory_kib(self) -> u32 {
        self.memory_kib
    }
    /// Number of memory passes per job.
    pub fn iterations(self) -> u32 {
        self.iterations
    }
    /// Number of Argon2 lanes in the accepted profile.
    pub fn parallelism(self) -> u32 {
        self.parallelism
    }
    /// Shared maximum of admitted jobs, including queued blocking tasks.
    pub fn max_jobs(self) -> usize {
        self.max_jobs
    }

    /// Builds the library hasher without secret pepper or custom associated data.
    pub(super) fn hasher(self) -> Result<Argon2<'static>, ConfigError> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| ConfigError::InvalidProfile)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}
