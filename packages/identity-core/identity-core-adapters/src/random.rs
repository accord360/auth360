//! Private fallible entropy source; production callers cannot inject weak RNGs.

use identity_core_application::ports::error::DependencyError;
use ring::rand::{SecureRandom, SystemRandom};

/// Internal seam for deterministic failure tests, never exposed in the public API.
pub(crate) trait Entropy {
    /// Fills every output byte or fails; callers must discard partial buffers.
    fn fill(&self, output: &mut [u8]) -> Result<(), DependencyError>;
}

/// Uses the platform-backed cryptographic random generator with no fallback.
pub(crate) struct SystemEntropy;

/// Maps entropy-source errors into sanitized application outcomes.
impl Entropy for SystemEntropy {
    /// Requests fresh random bytes without exposing the underlying error.
    fn fill(&self, output: &mut [u8]) -> Result<(), DependencyError> {
        SystemRandom::new()
            .fill(output)
            .map_err(|_| DependencyError::Unavailable)
    }
}
