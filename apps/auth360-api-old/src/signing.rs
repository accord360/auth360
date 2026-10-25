use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};

use crate::{config::SecretKey, error::KernelError};

pub struct GeneratedKey {
    pub public_jwk: serde_json::Value,
    pub encrypted_private_key: Vec<u8>,
    pub encryption_nonce: [u8; 12],
    pub backend_ref: String,
}

#[async_trait::async_trait]
pub trait KeyBackend: Send + Sync {
    fn accepts_reference(&self, reference: &str) -> bool;
    async fn generate_es256(
        &self,
        kid: &str,
        used_refs: &[String],
    ) -> Result<GeneratedKey, KernelError>;
    async fn sign_es256(
        &self,
        backend_ref: &str,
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

#[async_trait::async_trait]
impl KeyBackend for LocalDevelopmentKeyBackend {
    fn accepts_reference(&self, reference: &str) -> bool {
        reference.starts_with("local-dev:")
    }
    async fn generate_es256(
        &self,
        kid: &str,
        used_refs: &[String],
    ) -> Result<GeneratedKey, KernelError> {
        let _ = used_refs;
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

    async fn sign_es256(
        &self,
        backend_ref: &str,
        encrypted_private_key: &[u8],
        nonce: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, KernelError> {
        if !backend_ref.starts_with("local-dev:") {
            return Err(crate::kms::unavailable());
        }
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| KernelError::Internal)?;
        let mut private_key = zeroize::Zeroizing::new(encrypted_private_key.to_vec());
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

pub(crate) struct KmsKeyBackend {
    pub transport: std::sync::Arc<dyn crate::kms::KmsTransport>,
    pub keys: Vec<String>,
}
#[async_trait::async_trait]
impl KeyBackend for KmsKeyBackend {
    fn accepts_reference(&self, reference: &str) -> bool {
        self.keys.iter().any(|key| key == reference)
    }
    async fn generate_es256(
        &self,
        kid: &str,
        used_refs: &[String],
    ) -> Result<GeneratedKey, KernelError> {
        let key = self
            .keys
            .iter()
            .find(|key| !used_refs.contains(key))
            .ok_or_else(|| {
                KernelError::configuration("configure an unused KMS signing key before rotation")
            })?;
        let der = self.transport.public_key(key).await?;
        let public_jwk = public_jwk_from_spki(&der, kid)?;
        Ok(GeneratedKey {
            public_jwk,
            encrypted_private_key: Vec::new(),
            encryption_nonce: [0; 12],
            backend_ref: key.clone(),
        })
    }
    async fn sign_es256(
        &self,
        reference: &str,
        encrypted: &[u8],
        _nonce: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, KernelError> {
        if !self.keys.iter().any(|key| key == reference) || !encrypted.is_empty() {
            return Err(crate::kms::unavailable());
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, message);
        let signature = self.transport.sign(reference, digest.as_ref()).await?;
        jose_signature(&signature)
    }
}
pub(crate) fn public_jwk_from_spki(
    der: &[u8],
    kid: &str,
) -> Result<serde_json::Value, KernelError> {
    use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::DecodePublicKey};
    let public =
        p256::PublicKey::from_public_key_der(der).map_err(|_| crate::kms::unavailable())?;
    let point = public.to_sec1_point(false);
    let point = point.as_bytes();
    if point.len() != 65 || point[0] != 4 {
        return Err(crate::kms::unavailable());
    }
    Ok(
        serde_json::json!({"kty":"EC","use":"sig","crv":"P-256","alg":"ES256","kid":kid,"x":URL_SAFE_NO_PAD.encode(&point[1..33]),"y":URL_SAFE_NO_PAD.encode(&point[33..65])}),
    )
}
pub(crate) fn jose_signature(der: &[u8]) -> Result<Vec<u8>, KernelError> {
    let signature = p256::ecdsa::Signature::from_der(der).map_err(|_| crate::kms::unavailable())?;
    Ok(signature.to_bytes().to_vec())
}

/// Readiness uses the same configured key ownership boundary as signing.
pub(crate) async fn usable_key_count<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    state: &crate::AppState,
    realm_id: &str,
) -> Result<i64, KernelError> {
    let Some(backend) = state.key_backend() else {
        return Ok(0);
    };
    let references:Vec<String>=sqlx::query_scalar("SELECT backend_ref FROM signing_keys WHERE realm_id=$1 AND status='active' AND not_before<=NOW() AND (sign_until IS NULL OR sign_until>NOW())").bind(realm_id).fetch_all(executor).await?;
    Ok(references
        .iter()
        .filter(|reference| backend.accepts_reference(reference))
        .count() as i64)
}

#[cfg(test)]
mod tests {
    use super::{KeyBackend, LocalDevelopmentKeyBackend};
    use crate::config::SecretKey;

    #[tokio::test]
    async fn generated_key_is_public_only_and_can_sign() {
        let backend = LocalDevelopmentKeyBackend::new(SecretKey::for_tests(13));
        let generated = backend.generate_es256("kid_test", &[]).await.unwrap();
        let serialized = generated.public_jwk.to_string();
        assert!(!serialized.contains("\"d\":"));
        assert_eq!(generated.encryption_nonce.len(), 12);
        let signature = backend
            .sign_es256(
                &generated.backend_ref,
                &generated.encrypted_private_key,
                &generated.encryption_nonce,
                b"message",
            )
            .await
            .unwrap();
        assert_eq!(signature.len(), 64);
    }
}
