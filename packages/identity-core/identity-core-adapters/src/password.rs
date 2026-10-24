//! Bounded Argon2id verification with shared admission and real dummy work.

use crate::random::{Entropy, SystemEntropy};
use argon2::{
    PasswordHasher, PasswordVerifier as _,
    password_hash::{Error as HashError, PasswordHash as ParsedHash, SaltString},
};
use identity_core_application::{
    authentication::input::{Password, PasswordHash},
    ports::{
        authentication::{PasswordEnrollment, PasswordVerifier},
        error::DependencyError,
    },
};
use std::{fmt, sync::Arc};
use work::WorkPool;

mod config;
mod work;
pub use config::{Argon2Config, ConfigError};

/// An exact-profile password verifier. Clones share capacity and a private dummy hash.
///
/// Construct once per resource boundary and clone as needed. This adapter does not
/// support peppers or accept arbitrary profiles. Enrollment shares verification capacity.
#[derive(Clone)]
pub struct Argon2PasswordVerifier {
    /// Immutable accepted cost tuple and resource budget.
    config: Argon2Config,
    /// Shared bounded blocking work executor.
    pool: WorkPool,
    /// Private PHC dummy material, never exposed in Debug or errors.
    dummy: Arc<PasswordHash>,
}

/// Debug shows non-secret configuration only.
impl fmt::Debug for Argon2PasswordVerifier {
    /// Omits dummy hash, inputs and worker state.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Argon2PasswordVerifier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Fallible initialization and shared bounded password execution.
impl Argon2PasswordVerifier {
    /// Initializes a fresh dummy hash on a blocking worker inside a Tokio runtime.
    ///
    /// # Errors
    /// Returns Unavailable on missing runtime, entropy or worker failure.
    /// No usable verifier is returned on initialization failure.
    pub async fn new(config: Argon2Config) -> Result<Self, DependencyError> {
        Self::initialize(config, WorkPool::new(config.max_jobs()), &SystemEntropy).await
    }

    /// Initializes through private injected boundaries for deterministic failure tests.
    async fn initialize(
        config: Argon2Config,
        pool: WorkPool,
        entropy: &impl Entropy,
    ) -> Result<Self, DependencyError> {
        let mut seed = [0u8; 48];
        entropy
            .fill(&mut seed)
            .map_err(|_| DependencyError::Unavailable)?;
        let dummy = pool
            .run(move || {
                let salt = SaltString::encode_b64(&seed[..16])
                    .map_err(|_| DependencyError::Unavailable)?;
                let encoded = config
                    .hasher()
                    .map_err(|_| DependencyError::Unavailable)?
                    .hash_password(&seed[16..], &salt)
                    .map_err(|_| DependencyError::Unavailable)?
                    .to_string();
                PasswordHash::new(encoded).map_err(|_| DependencyError::Unavailable)
            })
            .await?;
        Ok(Self {
            config,
            pool,
            dummy: Arc::new(dummy),
        })
    }

    /// Preflights before scheduling or copying, then verifies owned bounded inputs.
    async fn verify_encoded(
        &self,
        password: &Password,
        hash: &PasswordHash,
    ) -> Result<bool, DependencyError> {
        preflight(hash.expose_secret(), self.config)?;
        let password = password.expose_secret().as_bytes().to_vec();
        let encoded = hash.expose_secret().to_owned();
        let config = self.config;
        self.pool
            .run(move || {
                // Reparse the same immutable bounded copy for borrowed PHC lifetimes.
                let parsed = preflight(&encoded, config)?;
                match config
                    .hasher()
                    .map_err(|_| DependencyError::Unavailable)?
                    .verify_password(&password, &parsed)
                {
                    Ok(()) => Ok(true),
                    Err(HashError::Password) => Ok(false),
                    Err(_) => Err(DependencyError::Unavailable),
                }
            })
            .await
    }
}

/// Shares verification admission so enrollment cannot bypass resource budgets.
impl PasswordEnrollment for Argon2PasswordVerifier {
    /// Preserves exact password bytes and creates an independent 128-bit salt.
    async fn hash(&self, password: &Password) -> Result<PasswordHash, DependencyError> {
        self.hash_with(password, &SystemEntropy).await
    }
}

/// Private entropy injection supports deterministic failure verification.
impl Argon2PasswordVerifier {
    /// Generates no hash when entropy or worker admission fails.
    async fn hash_with(
        &self,
        password: &Password,
        entropy: &impl Entropy,
    ) -> Result<PasswordHash, DependencyError> {
        let mut salt = [0u8; 16];
        entropy
            .fill(&mut salt)
            .map_err(|_| DependencyError::Unavailable)?;
        let password = password.expose_secret().as_bytes().to_vec();
        let config = self.config;
        self.pool
            .run(move || {
                let salt =
                    SaltString::encode_b64(&salt).map_err(|_| DependencyError::Unavailable)?;
                let encoded = config
                    .hasher()
                    .map_err(|_| DependencyError::Unavailable)?
                    .hash_password(&password, &salt)
                    .map_err(|_| DependencyError::Unavailable)?
                    .to_string();
                PasswordHash::new(encoded).map_err(|_| DependencyError::Unavailable)
            })
            .await
    }
    /// Validates a supplied bootstrap PHC before storing or admitting expensive work.
    pub fn validate_hash(&self, hash: &PasswordHash) -> Result<(), DependencyError> {
        preflight(hash.expose_secret(), self.config).map(|_| ())
    }
}

/// Implements both real and dummy verification through the same worker path.
impl PasswordVerifier for Argon2PasswordVerifier {
    /// Returns mismatch only for a valid supported hash with an incorrect password.
    async fn verify(
        &self,
        password: &Password,
        hash: &PasswordHash,
    ) -> Result<bool, DependencyError> {
        self.verify_encoded(password, hash).await
    }

    /// Performs actual verification, discarding match/mismatch and returning no identity.
    async fn verify_dummy(&self, password: &Password) -> Result<(), DependencyError> {
        self.verify_encoded(password, &self.dummy).await.map(|_| ())
    }
}

/// Rejects unsupported PHC structure/costs before a memory-hard operation starts.
fn preflight(encoded: &str, config: Argon2Config) -> Result<ParsedHash<'_>, DependencyError> {
    let invalid = DependencyError::InvalidData;
    if encoded.len() > PasswordHash::MAX_BYTES {
        return Err(invalid);
    }
    let parsed = ParsedHash::new(encoded).map_err(|_| invalid)?;
    if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(19) {
        return Err(invalid);
    }
    let mut seen = [false; 3];
    for (name, value) in parsed.params.iter() {
        let (index, expected) = match name.as_str() {
            "m" => (0, config.memory_kib()),
            "t" => (1, config.iterations()),
            "p" => (2, config.parallelism()),
            _ => return Err(invalid),
        };
        if seen[index] || value.decimal().map_err(|_| invalid)? != expected {
            return Err(invalid);
        }
        seen[index] = true;
    }
    if seen != [true; 3] {
        return Err(invalid);
    }
    let mut salt = [0u8; 64];
    if parsed
        .salt
        .ok_or(invalid)?
        .decode_b64(&mut salt)
        .map_err(|_| invalid)?
        .len()
        != 16
        || parsed.hash.as_ref().ok_or(invalid)?.len() != 32
    {
        return Err(invalid);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests;
