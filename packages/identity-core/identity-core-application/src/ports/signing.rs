//! Algorithm-specific signing capability with opaque, authenticated key custody.
use crate::ports::{envelope::EnvelopeContext, error::DependencyError};
use std::future::Future;
/// Encrypted/backend-bound signing material; deliberately not Debug or Serialize.
pub struct SigningMaterial {
    /// Uncompressed SEC1 P-256 public point, safe for JWKS projection.
    pub public_key: Vec<u8>,
    /// Versioned authenticated private-key or remote-reference envelope.
    pub protected: Vec<u8>,
}
/// Narrow ES256 capability; backend choice and allowlists belong to composition.
pub trait Es256Signer: Send + Sync {
    /// Provisions protected material; a remote backend requires an allowlisted reference.
    fn provision(
        &self,
        context: EnvelopeContext,
        reference: Option<&str>,
    ) -> impl Future<Output = Result<SigningMaterial, DependencyError>> + Send;
    /// Signs exact bounded bytes and returns the 64-byte JOSE R||S representation.
    fn sign(
        &self,
        context: EnvelopeContext,
        material: &SigningMaterial,
        message: &[u8],
    ) -> impl Future<Output = Result<[u8; 64], DependencyError>> + Send;
}
