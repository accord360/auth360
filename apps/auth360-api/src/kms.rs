//! Bounded AWS custody transport. SDK errors never cross this boundary.
use crate::error::KernelError;
use async_trait::async_trait;
use aws_sdk_kms::{
    primitives::Blob,
    types::{KeySpec, KeyUsageType, MessageType, SigningAlgorithmSpec},
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub(crate) fn unavailable() -> KernelError {
    KernelError::UnavailableCapability("key custody is unavailable".into())
}
pub(crate) type Context = HashMap<String, String>;
#[async_trait]
pub(crate) trait KmsTransport: Send + Sync {
    async fn public_key(&self, key: &str) -> Result<Vec<u8>, KernelError>;
    async fn sign(&self, key: &str, digest: &[u8]) -> Result<Vec<u8>, KernelError>;
    async fn wrap(&self, key: &str, plain: &[u8], context: Context)
    -> Result<Vec<u8>, KernelError>;
    async fn unwrap(
        &self,
        key: &str,
        cipher: &[u8],
        context: Context,
    ) -> Result<Zeroizing<Vec<u8>>, KernelError>;
    async fn rewrap(
        &self,
        old: &str,
        new: &str,
        cipher: &[u8],
        context: Context,
    ) -> Result<Vec<u8>, KernelError>;
    async fn wrapping_ready(&self, key: &str) -> Result<(), KernelError>;
}
pub(crate) struct AwsKms {
    client: aws_sdk_kms::Client,
}
impl AwsKms {
    pub(crate) async fn connect(region: &str) -> Result<Arc<dyn KmsTransport>, KernelError> {
        // The standard AWS credential chain supports workload roles; no application secrets.
        let config = tokio::time::timeout(
            Duration::from_secs(5),
            aws_config::defaults(aws_config::BehaviorVersion::latest())
                .region(aws_config::Region::new(region.to_owned()))
                .load(),
        )
        .await
        .map_err(|_| unavailable())?;
        let config = aws_sdk_kms::config::Builder::from(&config)
            .timeout_config(
                aws_sdk_kms::config::timeout::TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(5))
                    .operation_attempt_timeout(Duration::from_secs(2))
                    .build(),
            )
            .retry_config(aws_sdk_kms::config::retry::RetryConfig::standard().with_max_attempts(2))
            .build();
        Ok(Arc::new(Self {
            client: aws_sdk_kms::Client::from_conf(config),
        }))
    }
}
#[async_trait]
impl KmsTransport for AwsKms {
    async fn public_key(&self, key: &str) -> Result<Vec<u8>, KernelError> {
        let metadata = self
            .client
            .describe_key()
            .key_id(key)
            .send()
            .await
            .map_err(|_| unavailable())?
            .key_metadata
            .ok_or_else(unavailable)?;
        if !metadata.enabled() {
            return Err(unavailable());
        }
        let out = self
            .client
            .get_public_key()
            .key_id(key)
            .send()
            .await
            .map_err(|_| unavailable())?;
        if out.key_spec() != Some(&KeySpec::EccNistP256)
            || out.key_usage() != Some(&KeyUsageType::SignVerify)
            || !out
                .signing_algorithms()
                .contains(&SigningAlgorithmSpec::EcdsaSha256)
        {
            return Err(unavailable());
        }
        Ok(out.public_key.ok_or_else(unavailable)?.into_inner())
    }
    async fn sign(&self, key: &str, digest: &[u8]) -> Result<Vec<u8>, KernelError> {
        let out = self
            .client
            .sign()
            .key_id(key)
            .message(Blob::new(digest))
            .message_type(MessageType::Digest)
            .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
            .send()
            .await
            .map_err(|_| unavailable())?;
        Ok(out.signature.ok_or_else(unavailable)?.into_inner())
    }
    async fn wrap(
        &self,
        key: &str,
        plain: &[u8],
        context: Context,
    ) -> Result<Vec<u8>, KernelError> {
        let out = self
            .client
            .encrypt()
            .key_id(key)
            .plaintext(Blob::new(plain))
            .set_encryption_context(Some(context))
            .send()
            .await
            .map_err(|_| unavailable())?;
        Ok(out.ciphertext_blob.ok_or_else(unavailable)?.into_inner())
    }
    async fn unwrap(
        &self,
        key: &str,
        cipher: &[u8],
        context: Context,
    ) -> Result<Zeroizing<Vec<u8>>, KernelError> {
        let out = self
            .client
            .decrypt()
            .key_id(key)
            .ciphertext_blob(Blob::new(cipher))
            .set_encryption_context(Some(context))
            .send()
            .await
            .map_err(|_| unavailable())?;
        Ok(Zeroizing::new(
            out.plaintext.ok_or_else(unavailable)?.into_inner(),
        ))
    }
    async fn rewrap(
        &self,
        old: &str,
        new: &str,
        cipher: &[u8],
        context: Context,
    ) -> Result<Vec<u8>, KernelError> {
        let out = self
            .client
            .re_encrypt()
            .source_key_id(old)
            .destination_key_id(new)
            .ciphertext_blob(Blob::new(cipher))
            .set_source_encryption_context(Some(context.clone()))
            .set_destination_encryption_context(Some(context))
            .send()
            .await
            .map_err(|_| unavailable())?;
        Ok(out.ciphertext_blob.ok_or_else(unavailable)?.into_inner())
    }
    async fn wrapping_ready(&self, key: &str) -> Result<(), KernelError> {
        let out = self
            .client
            .describe_key()
            .key_id(key)
            .send()
            .await
            .map_err(|_| unavailable())?;
        let metadata = out.key_metadata.ok_or_else(unavailable)?;
        if !metadata.enabled()
            || metadata.key_usage() != Some(&KeyUsageType::EncryptDecrypt)
            || metadata.key_spec() != Some(&KeySpec::SymmetricDefault)
        {
            return Err(unavailable());
        }
        Ok(())
    }
}
