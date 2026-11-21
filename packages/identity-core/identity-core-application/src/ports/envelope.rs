//! Authenticated storage envelopes for recoverable secrets, separate from token verifiers.
use crate::ports::{error::DependencyError, opaque_token::TokenContext};
use identity_core_domain::identity::IdentityId;
use std::future::Future;

/// Trusted owner and record identity supplied by persistence, never ciphertext claims.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeContext {
    /// Identity-plane, subject and cryptographic purpose.
    pub token: TokenContext,
    /// Immutable record selector prevents substitution between the same owner's records.
    pub record: IdentityId,
}

/// Bounded recoverable-secret encryption; product adapters choose explicit custody.
pub trait SecretEnvelope: Send + Sync {
    /// Encrypts exact plaintext with authenticated context and fresh entropy.
    fn seal(
        &self,
        context: EnvelopeContext,
        plaintext: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, DependencyError>> + Send;
    /// Authenticates ciphertext and context before returning plaintext.
    fn open(
        &self,
        context: EnvelopeContext,
        ciphertext: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, DependencyError>> + Send;
}
