//! Local encrypted ES256 signing and public verification with no fallback custody.
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
    signing::{Es256Signer, SigningMaterial},
};
use ring::{
    rand::SystemRandom,
    signature::{self, KeyPair},
};
/// Explicit development signing backend with injected authenticated key encryption.
pub struct LocalEs256Signer<E> {
    /// Deployment-owned envelope implementation.
    envelope: E,
}
impl<E: SecretEnvelope> LocalEs256Signer<E> {
    /// Composition must restrict local custody to explicitly selected development mode.
    pub fn new(envelope: E) -> Self {
        Self { envelope }
    }
}
/// Verifies a JOSE ES256 signature against a public SEC1 point.
pub fn verify_es256(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), DependencyError> {
    if public.len() != 65 || public[0] != 4 || message.len() > 65536 || signature.len() != 64 {
        return Err(DependencyError::Unavailable);
    }
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, public)
        .verify(message, signature)
        .map_err(|_| DependencyError::Unavailable)
}
impl<E: SecretEnvelope> Es256Signer for LocalEs256Signer<E> {
    async fn provision(
        &self,
        context: EnvelopeContext,
        reference: Option<&str>,
    ) -> Result<SigningMaterial, DependencyError> {
        if reference.is_some() {
            return Err(DependencyError::Unavailable);
        }
        let rng = SystemRandom::new();
        let document = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .map_err(|_| DependencyError::Unavailable)?;
        let pair = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            document.as_ref(),
            &rng,
        )
        .map_err(|_| DependencyError::Unavailable)?;
        Ok(SigningMaterial {
            public_key: pair.public_key().as_ref().to_vec(),
            protected: self.envelope.seal(context, document.as_ref()).await?,
        })
    }
    async fn sign(
        &self,
        context: EnvelopeContext,
        material: &SigningMaterial,
        message: &[u8],
    ) -> Result<[u8; 64], DependencyError> {
        if message.len() > 65536 {
            return Err(DependencyError::Unavailable);
        }
        let document = self.envelope.open(context, &material.protected).await?;
        let rng = SystemRandom::new();
        let pair = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &document,
            &rng,
        )
        .map_err(|_| DependencyError::Unavailable)?;
        if pair.public_key().as_ref() != material.public_key {
            return Err(DependencyError::Unavailable);
        }
        pair.sign(&rng, message)
            .map_err(|_| DependencyError::Unavailable)?
            .as_ref()
            .try_into()
            .map_err(|_| DependencyError::Unavailable)
    }
}
