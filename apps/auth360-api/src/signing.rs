use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};

use crate::{config::SecretKey, error::KernelError};

// Signing-key generation has no route yet in the new plane - it was removed with `control.rs` at
// cutover (12.7) and is a documented gap for a future change - so this is unreachable from
// production today. Kept, not deleted, because the backend abstraction and its implementation are
// real, tested capability that future work needs rather than legacy cruft.
#[allow(dead_code)]
pub struct GeneratedKey {
    pub public_jwk: serde_json::Value,
    pub encrypted_private_key: Vec<u8>,
    pub encryption_nonce: [u8; 12],
    pub backend_ref: String,
}

pub trait KeyBackend: Send + Sync {
    #[allow(dead_code)]
    fn generate_es256(&self, kid: &str) -> Result<GeneratedKey, KernelError>;
    fn sign_es256(
        &self,
        encrypted_private_key: &[u8],
        nonce: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, KernelError>;
}

#[derive(Clone)]
pub struct LocalDevelopmentKeyBackend {
    encryption_key: SecretKey,
}

impl LocalDevelopmentKeyBackend {
    pub fn new(encryption_key: SecretKey) -> Self {
        Self { encryption_key }
    }

    fn cipher(&self) -> Result<LessSafeKey, KernelError> {
        let key = UnboundKey::new(&AES_256_GCM, self.encryption_key.expose_to_crypto())
            .map_err(|_| KernelError::configuration("invalid development encryption key"))?;
        Ok(LessSafeKey::new(key))
    }
}

impl KeyBackend for LocalDevelopmentKeyBackend {
    fn generate_es256(&self, kid: &str) -> Result<GeneratedKey, KernelError> {
        let random = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .map_err(|_| KernelError::Internal)?;
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &random)
                .map_err(|_| KernelError::Internal)?;
        let public = pair.public_key().as_ref();
        if public.len() != 65 || public[0] != 4 {
            return Err(KernelError::Internal);
        }
        let public_jwk = serde_json::json!({
            "kty": "EC",
            "use": "sig",
            "crv": "P-256",
            "alg": "ES256",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&public[33..65]),
        });

        let mut nonce = [0_u8; 12];
        random.fill(&mut nonce).map_err(|_| KernelError::Internal)?;
        let mut encrypted_private_key = document.as_ref().to_vec();
        self.cipher()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut encrypted_private_key,
            )
            .map_err(|_| KernelError::Internal)?;

        Ok(GeneratedKey {
            public_jwk,
            encrypted_private_key,
            encryption_nonce: nonce,
            backend_ref: format!("local-dev:{kid}"),
        })
    }

    fn sign_es256(
        &self,
        encrypted_private_key: &[u8],
        nonce: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, KernelError> {
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| KernelError::Internal)?;
        let mut private_key = encrypted_private_key.to_vec();
        let plaintext = self
            .cipher()?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut private_key,
            )
            .map_err(|_| KernelError::Internal)?;
        let random = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, plaintext, &random)
            .map_err(|_| KernelError::Internal)?;
        let signature = pair
            .sign(&random, message)
            .map_err(|_| KernelError::Internal)?;
        Ok(signature.as_ref().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyBackend, LocalDevelopmentKeyBackend};
    use crate::config::SecretKey;

    #[test]
    fn generated_key_is_public_only_and_can_sign() {
        let backend = LocalDevelopmentKeyBackend::new(SecretKey::for_tests(13));
        let generated = backend.generate_es256("kid_test").unwrap();
        let serialized = generated.public_jwk.to_string();
        assert!(!serialized.contains("\"d\":"));
        assert_eq!(generated.encryption_nonce.len(), 12);
        let signature = backend
            .sign_es256(
                &generated.encrypted_private_key,
                &generated.encryption_nonce,
                b"message",
            )
            .unwrap();
        assert_eq!(signature.len(), 64);
    }
}
