//! Bounded AWS KMS custody with explicit allowlists and authenticated owner context.
use crate::{envelope::context_bytes, signing::verify_es256};
use aws_sdk_kms::{
    primitives::Blob,
    types::{KeySpec, KeyUsageType, MessageType, SigningAlgorithmSpec},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
    signing::{Es256Signer, SigningMaterial},
};
use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::DecodePublicKey};
use std::{collections::HashMap, future::Future, time::Duration};
/// Narrow injectable KMS transport for controlled failure and context tests.
pub trait KmsTransport: Send + Sync {
    /// Returns DER SPKI only for enabled P-256 signing keys.
    fn public_key(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Vec<u8>, DependencyError>> + Send;
    /// Signs a SHA-256 digest using ECDSA_SHA_256, returning DER.
    fn sign(
        &self,
        key: &str,
        digest: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, DependencyError>> + Send;
    /// Encrypts bounded plaintext with exact authenticated context.
    fn encrypt(
        &self,
        key: &str,
        plaintext: &[u8],
        context: String,
    ) -> impl Future<Output = Result<Vec<u8>, DependencyError>> + Send;
    /// Decrypts only under the configured wrapping key and exact context.
    fn decrypt(
        &self,
        key: &str,
        ciphertext: &[u8],
        context: String,
    ) -> impl Future<Output = Result<Vec<u8>, DependencyError>> + Send;
}
/// AWS transport using workload credentials, bounded retries and sanitized errors.
pub struct AwsKmsTransport {
    /// SDK handle; never reflected in diagnostics or HTTP.
    client: aws_sdk_kms::Client,
}
impl AwsKmsTransport {
    /// Uses the standard credential chain and an explicitly configured region.
    pub async fn connect(region: &str) -> Result<Self, DependencyError> {
        let config = tokio::time::timeout(
            Duration::from_secs(5),
            aws_config::defaults(aws_config::BehaviorVersion::latest())
                .region(aws_config::Region::new(region.to_owned()))
                .load(),
        )
        .await
        .map_err(|_| DependencyError::Unavailable)?;
        let config = aws_sdk_kms::config::Builder::from(&config)
            .timeout_config(
                aws_sdk_kms::config::timeout::TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(5))
                    .operation_attempt_timeout(Duration::from_secs(2))
                    .build(),
            )
            .retry_config(aws_sdk_kms::config::retry::RetryConfig::standard().with_max_attempts(2))
            .build();
        Ok(Self {
            client: aws_sdk_kms::Client::from_conf(config),
        })
    }
}
/// Authenticated KMS context contains opaque identifiers, never the protected secret.
fn aws_context(value: String) -> HashMap<String, String> {
    HashMap::from([("identity-core-envelope-v1".into(), value)])
}
impl KmsTransport for AwsKmsTransport {
    async fn public_key(&self, key: &str) -> Result<Vec<u8>, DependencyError> {
        let metadata = self
            .client
            .describe_key()
            .key_id(key)
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?
            .key_metadata
            .ok_or(DependencyError::Unavailable)?;
        if !metadata.enabled() {
            return Err(DependencyError::Unavailable);
        }
        let out = self
            .client
            .get_public_key()
            .key_id(key)
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        if out.key_spec() != Some(&KeySpec::EccNistP256)
            || out.key_usage() != Some(&KeyUsageType::SignVerify)
            || !out
                .signing_algorithms()
                .contains(&SigningAlgorithmSpec::EcdsaSha256)
        {
            return Err(DependencyError::Unavailable);
        }
        Ok(out
            .public_key
            .ok_or(DependencyError::Unavailable)?
            .into_inner())
    }
    async fn sign(&self, key: &str, digest: &[u8]) -> Result<Vec<u8>, DependencyError> {
        let out = self
            .client
            .sign()
            .key_id(key)
            .message(Blob::new(digest))
            .message_type(MessageType::Digest)
            .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(out
            .signature
            .ok_or(DependencyError::Unavailable)?
            .into_inner())
    }
    async fn encrypt(
        &self,
        key: &str,
        plaintext: &[u8],
        context: String,
    ) -> Result<Vec<u8>, DependencyError> {
        let out = self
            .client
            .encrypt()
            .key_id(key)
            .plaintext(Blob::new(plaintext))
            .set_encryption_context(Some(aws_context(context)))
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(out
            .ciphertext_blob
            .ok_or(DependencyError::Unavailable)?
            .into_inner())
    }
    async fn decrypt(
        &self,
        key: &str,
        ciphertext: &[u8],
        context: String,
    ) -> Result<Vec<u8>, DependencyError> {
        let out = self
            .client
            .decrypt()
            .key_id(key)
            .ciphertext_blob(Blob::new(ciphertext))
            .set_encryption_context(Some(aws_context(context)))
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(out
            .plaintext
            .ok_or(DependencyError::Unavailable)?
            .into_inner())
    }
}
/// Explicit remote key custody; no local key creation or fallback on any failure.
pub struct KmsCustody<T> {
    /// Bounded transport implementation.
    transport: T,
    /// Exact symmetric wrapping-key ARN.
    wrapping_key: String,
    /// Exact signing-key ARNs permitted for this deployment.
    signing_keys: Vec<String>,
}
impl<T: KmsTransport> KmsCustody<T> {
    /// Creates envelope-only custody with no permitted signing key references.
    pub fn envelope_only(transport: T, wrapping_key: String) -> Result<Self, DependencyError> {
        if !key_arn(&wrapping_key) {
            return Err(DependencyError::Unavailable);
        }
        Ok(Self {
            transport,
            wrapping_key,
            signing_keys: Vec::new(),
        })
    }
    /// Requires immutable key ARNs, never mutable aliases or arbitrary per-request references.
    pub fn new(
        transport: T,
        wrapping_key: String,
        signing_keys: Vec<String>,
    ) -> Result<Self, DependencyError> {
        if !key_arn(&wrapping_key)
            || signing_keys.is_empty()
            || signing_keys.len() > 100
            || signing_keys
                .iter()
                .any(|k| !key_arn(k) || *k == wrapping_key)
        {
            return Err(DependencyError::Unavailable);
        }
        Ok(Self {
            transport,
            wrapping_key,
            signing_keys,
        })
    }
}
/// Restricts references to immutable regional KMS key ARNs.
pub fn key_arn(value: &str) -> bool {
    let parts: Vec<_> = value.split(':').collect();
    parts.len() == 6
        && parts[0] == "arn"
        && matches!(parts[1], "aws" | "aws-us-gov" | "aws-cn")
        && parts[2] == "kms"
        && !parts[3].is_empty()
        && parts[4].len() == 12
        && parts[4].bytes().all(|b| b.is_ascii_digit())
        && parts[5].strip_prefix("key/").is_some_and(|id| {
            !id.is_empty()
                && id.len() <= 128
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
impl<T: KmsTransport> SecretEnvelope for KmsCustody<T> {
    async fn seal(
        &self,
        context: EnvelopeContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        if plaintext.len() > 4096 {
            return Err(DependencyError::Unavailable);
        }
        let cipher = tokio::time::timeout(
            Duration::from_secs(5),
            self.transport.encrypt(
                &self.wrapping_key,
                plaintext,
                URL_SAFE_NO_PAD.encode(context_bytes(context)),
            ),
        )
        .await
        .map_err(|_| DependencyError::Unavailable)??;
        if cipher.is_empty() || cipher.len() > 6144 {
            return Err(DependencyError::Unavailable);
        }
        let mut result = vec![1];
        result.extend(cipher);
        Ok(result)
    }
    async fn open(
        &self,
        context: EnvelopeContext,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        if !(2..=6145).contains(&ciphertext.len()) || ciphertext[0] != 1 {
            return Err(DependencyError::Unavailable);
        }
        let plain = tokio::time::timeout(
            Duration::from_secs(5),
            self.transport.decrypt(
                &self.wrapping_key,
                &ciphertext[1..],
                URL_SAFE_NO_PAD.encode(context_bytes(context)),
            ),
        )
        .await
        .map_err(|_| DependencyError::Unavailable)??;
        if plain.len() > 4096 {
            return Err(DependencyError::Unavailable);
        }
        Ok(plain)
    }
}
impl<T: KmsTransport> Es256Signer for KmsCustody<T> {
    async fn provision(
        &self,
        context: EnvelopeContext,
        reference: Option<&str>,
    ) -> Result<SigningMaterial, DependencyError> {
        let key = reference
            .filter(|key| self.signing_keys.iter().any(|allowed| allowed == key))
            .ok_or(DependencyError::Unavailable)?;
        let der = tokio::time::timeout(Duration::from_secs(5), self.transport.public_key(key))
            .await
            .map_err(|_| DependencyError::Unavailable)??;
        if der.len() > 1024 {
            return Err(DependencyError::Unavailable);
        }
        let public = p256::PublicKey::from_public_key_der(&der)
            .map_err(|_| DependencyError::Unavailable)?
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        Ok(SigningMaterial {
            public_key: public,
            protected: self.seal(context, key.as_bytes()).await?,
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
        let plain = self.open(context, &material.protected).await?;
        let key = std::str::from_utf8(&plain).map_err(|_| DependencyError::Unavailable)?;
        if !self.signing_keys.iter().any(|allowed| allowed == key) {
            return Err(DependencyError::Unavailable);
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, message);
        let der = tokio::time::timeout(
            Duration::from_secs(5),
            self.transport.sign(key, digest.as_ref()),
        )
        .await
        .map_err(|_| DependencyError::Unavailable)??;
        let signature =
            p256::ecdsa::Signature::from_der(&der).map_err(|_| DependencyError::Unavailable)?;
        let fixed: [u8; 64] = signature
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| DependencyError::Unavailable)?;
        verify_es256(&material.public_key, message, &fixed)?;
        Ok(fixed)
    }
}
