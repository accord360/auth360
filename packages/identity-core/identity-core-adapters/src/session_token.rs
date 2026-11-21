//! Independent random session record IDs and opaque bearer secrets.

use crate::random::{Entropy, SystemEntropy};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_core_application::{
    ports::{
        authentication::{SessionMaterial, SessionTokenFactory},
        error::DependencyError,
    },
    session::token::SessionToken,
};
use identity_core_domain::session::SessionId;
use uuid::Uuid;

/// Generates UUIDv4 identifiers and independent 256-bit bearer tokens.
///
/// No secret or RNG state is retained. Storage must still enforce unique IDs and
/// persist only a token verifier. The generator does not prove authentication.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecureSessionTokenFactory;

/// Uses a fallible platform CSPRNG behind the application token factory contract.
impl SessionTokenFactory for SecureSessionTokenFactory {
    /// Returns fresh material, or Unavailable when random generation fails.
    fn generate(&self) -> Result<SessionMaterial, DependencyError> {
        generate_with(&SystemEntropy)
    }
}

/// Uses disjoint random bytes for the ID and token; partial fills never escape.
fn generate_with(entropy: &impl Entropy) -> Result<SessionMaterial, DependencyError> {
    let mut bytes = [0u8; 48];
    entropy
        .fill(&mut bytes)
        .map_err(|_| DependencyError::Unavailable)?;
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&bytes[..16]);
    id_bytes[6] = (id_bytes[6] & 0x0f) | 0x40;
    id_bytes[8] = (id_bytes[8] & 0x3f) | 0x80;
    let token = SessionToken::new(URL_SAFE_NO_PAD.encode(&bytes[16..]))
        .map_err(|_| DependencyError::InvalidData)?;
    Ok(SessionMaterial {
        id: SessionId::from_uuid(Uuid::from_bytes(id_bytes)),
        token,
    })
}

#[cfg(test)]
mod tests;
