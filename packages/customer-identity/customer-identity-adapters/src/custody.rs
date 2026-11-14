//! Explicit runtime custody dispatch; backend failures never select another implementation.
use crate::signing_config::SigningConfig;
use identity_core_adapters::{
    envelope::LocalSecretEnvelope,
    kms::{AwsKmsTransport, KmsCustody},
    ovh_kms::{OvhCustody, OvhHttp},
    signing::LocalEs256Signer,
};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
    signing::{Es256Signer, SigningMaterial},
};
/// Closed backend set selected once at startup.
pub enum Custody {
    /// Remote OVH signing and contextual wrapping.
    Ovh(OvhCustody<OvhHttp>),
    /// Local development custody with authenticated encrypted private keys.
    Local {
        /// ES256 signer protects PKCS#8 material with its configured envelope.
        signer: Box<LocalEs256Signer<LocalSecretEnvelope>>,
        /// Same explicit wrapping key for separately purpose-bound recoverable secrets.
        envelope: Box<LocalSecretEnvelope>,
    },
    /// Remote production custody, without plaintext signing keys in this process.
    Kms(KmsCustody<AwsKmsTransport>),
}
impl Custody {
    /// Connects configured dependencies without generating fallback keys.
    pub async fn initialize(config: &SigningConfig) -> Result<Self, DependencyError> {
        match config {
            SigningConfig::Ovh {
                profile,
                wrapping_key,
                signing_keys,
                ..
            } => {
                let custody =
                    OvhCustody::new(profile.connect()?, *wrapping_key, signing_keys.clone())?;
                custody.check().await?;
                Ok(Self::Ovh(custody))
            }
            SigningConfig::Local { key, .. } => Ok(Self::Local {
                signer: Box::new(LocalEs256Signer::new(LocalSecretEnvelope::new(key)?)),
                envelope: Box::new(LocalSecretEnvelope::new(key)?),
            }),
            SigningConfig::Kms {
                region,
                wrapping_key,
                signing_keys,
                ..
            } => Ok(Self::Kms(KmsCustody::new(
                AwsKmsTransport::connect(region).await?,
                wrapping_key.clone(),
                signing_keys.clone(),
            )?)),
        }
    }
    /// Stored backend discriminator is checked before any protected material is used.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local_dev",
            Self::Kms(_) => "aws_kms",
            Self::Ovh(_) => "ovh_kms",
        }
    }
}
impl Es256Signer for Custody {
    async fn provision(
        &self,
        context: EnvelopeContext,
        reference: Option<&str>,
    ) -> Result<SigningMaterial, DependencyError> {
        match self {
            Self::Local { signer, .. } => signer.provision(context, reference).await,
            Self::Kms(kms) => kms.provision(context, reference).await,
            Self::Ovh(kms) => kms.provision(context, reference).await,
        }
    }
    async fn sign(
        &self,
        context: EnvelopeContext,
        material: &SigningMaterial,
        message: &[u8],
    ) -> Result<[u8; 64], DependencyError> {
        match self {
            Self::Local { signer, .. } => signer.sign(context, material, message).await,
            Self::Kms(kms) => kms.sign(context, material, message).await,
            Self::Ovh(kms) => kms.sign(context, material, message).await,
        }
    }
}
impl SecretEnvelope for Custody {
    async fn seal(
        &self,
        context: EnvelopeContext,
        plain: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        match self {
            Self::Local { envelope, .. } => envelope.seal(context, plain).await,
            Self::Kms(kms) => kms.seal(context, plain).await,
            Self::Ovh(kms) => kms.seal(context, plain).await,
        }
    }
    async fn open(
        &self,
        context: EnvelopeContext,
        cipher: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        match self {
            Self::Local { envelope, .. } => envelope.open(context, cipher).await,
            Self::Kms(kms) => kms.open(context, cipher).await,
            Self::Ovh(kms) => kms.open(context, cipher).await,
        }
    }
}
