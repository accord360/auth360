//! Independent envelope custody. Google credentials are managed exclusively through API/UI.
use crate::{auth_config::AuthenticationConfig, bootstrap::setting, config::ConfigError};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_core_adapters::{
    envelope::LocalSecretEnvelope,
    kms::{AwsKmsTransport, KmsCustody, key_arn},
    ovh_kms::{OvhCustody, OvhHttp},
};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
};
/// Vault-only configuration; deliberately neither Debug nor Serialize.
pub enum VaultConfig {
    /// Independent OVH wrapping with scoped mounted authentication.
    Ovh {
        /// Explicit domain credentials.
        profile: crate::ovh_config::OvhConfig,
        /// Dedicated immutable vault key.
        wrapping_key: uuid::Uuid,
    },
    /// Explicit development wrapping key, independent from authentication/signing.
    Local([u8; 32]),
    /// Exact KMS wrapping key; no signing-key permission is needed.
    Kms {
        /// Explicit AWS region.
        region: String,
        /// Immutable wrapping-key ARN.
        wrapping_key: String,
    },
}
impl VaultConfig {
    /// Rejects incomplete, mixed or shared custody settings without fallback.
    pub fn parse(
        get: &impl Fn(&str) -> Option<String>,
        auth: Option<&AuthenticationConfig>,
    ) -> Result<Option<Self>, ConfigError> {
        let backend = get("CUSTOMER_VAULT_BACKEND");
        let local = setting(get, "CUSTOMER_VAULT_ENCRYPTION_KEY")?;
        let region = get("CUSTOMER_VAULT_KMS_REGION");
        let wrapping = get("CUSTOMER_VAULT_KMS_WRAPPING_KEY");
        if get("CUSTOMER_OVH_VAULT_WRAPPING_KEY").is_some() && backend.as_deref() != Some("ovh_kms")
        {
            return Err(ConfigError("CUSTOMER_VAULT_BACKEND"));
        }
        if backend.is_none() {
            if local.is_some() || region.is_some() || wrapping.is_some() {
                return Err(ConfigError("CUSTOMER_VAULT_BACKEND"));
            }
            return Ok(None);
        }
        let auth = auth.ok_or(ConfigError(
            "CUSTOMER_VAULT_BACKEND requires authentication",
        ))?;
        match backend.as_deref() {
            Some("ovh_kms") => {
                if local.is_some() || region.is_some() || wrapping.is_some() {
                    return Err(ConfigError("CUSTOMER_VAULT_BACKEND"));
                }
                let profile = crate::ovh_config::OvhConfig::parse(get)?;
                let wrapping_key = crate::ovh_config::key(
                    get("CUSTOMER_OVH_VAULT_WRAPPING_KEY"),
                    "CUSTOMER_OVH_VAULT_WRAPPING_KEY",
                )?;
                if get("CUSTOMER_OVH_KMS_WRAPPING_KEY").as_deref()
                    == Some(&wrapping_key.to_string())
                    || get("CUSTOMER_OVH_KMS_SIGNING_KEYS")
                        .is_some_and(|v| v.split(',').any(|v| v.trim() == wrapping_key.to_string()))
                {
                    return Err(ConfigError(
                        "CUSTOMER_OVH_VAULT_WRAPPING_KEY must be independent",
                    ));
                }
                Ok(Some(Self::Ovh {
                    profile,
                    wrapping_key,
                }))
            }
            Some("local_dev") => {
                if get("CUSTOMER_ENVIRONMENT").as_deref() != Some("local")
                    || region.is_some()
                    || wrapping.is_some()
                {
                    return Err(ConfigError("CUSTOMER_VAULT_BACKEND"));
                }
                let key: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(local.ok_or(ConfigError("CUSTOMER_VAULT_ENCRYPTION_KEY"))?)
                    .map_err(|_| ConfigError("CUSTOMER_VAULT_ENCRYPTION_KEY"))?
                    .try_into()
                    .map_err(|_| ConfigError("CUSTOMER_VAULT_ENCRYPTION_KEY"))?;
                let signing = setting(get, "CUSTOMER_SIGNING_ENCRYPTION_KEY")?
                    .map(|s| URL_SAFE_NO_PAD.decode(s))
                    .transpose()
                    .map_err(|_| ConfigError("CUSTOMER_SIGNING_ENCRYPTION_KEY"))?;
                if key == auth.admin_key
                    || key == auth.user_key
                    || signing.as_deref() == Some(key.as_slice())
                {
                    return Err(ConfigError(
                        "CUSTOMER_VAULT_ENCRYPTION_KEY must be independent",
                    ));
                }
                Ok(Some(Self::Local(key)))
            }
            Some("aws_kms") => {
                if local.is_some() {
                    return Err(ConfigError("CUSTOMER_VAULT_ENCRYPTION_KEY"));
                }
                let region = region
                    .filter(|v| {
                        !v.is_empty()
                            && v.len() <= 64
                            && v.bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    })
                    .ok_or(ConfigError("CUSTOMER_VAULT_KMS_REGION"))?;
                let wrapping_key = wrapping
                    .filter(|v| key_arn(v))
                    .ok_or(ConfigError("CUSTOMER_VAULT_KMS_WRAPPING_KEY"))?;
                if get("CUSTOMER_KMS_WRAPPING_KEY").as_ref() == Some(&wrapping_key)
                    || get("CUSTOMER_KMS_SIGNING_KEYS")
                        .is_some_and(|keys| keys.split(',').any(|k| k.trim() == wrapping_key))
                {
                    return Err(ConfigError(
                        "CUSTOMER_VAULT_KMS_WRAPPING_KEY must be independent",
                    ));
                }
                Ok(Some(Self::Kms {
                    region,
                    wrapping_key,
                }))
            }
            _ => Err(ConfigError("CUSTOMER_VAULT_BACKEND")),
        }
    }
}
/// Envelope capability only; cannot provision or sign local OAuth keys.
pub enum VaultCustody {
    /// OVH envelope without signing authority.
    Ovh(OvhCustody<OvhHttp>),
    /// Development envelope.
    Local(Box<LocalSecretEnvelope>),
    /// Remote envelope with an empty signing allowlist.
    Kms(KmsCustody<AwsKmsTransport>),
}
impl VaultCustody {
    /// Initializes the explicitly selected backend without fallback.
    pub async fn initialize(config: &VaultConfig) -> Result<Self, DependencyError> {
        match config {
            VaultConfig::Ovh {
                profile,
                wrapping_key,
            } => {
                let custody = OvhCustody::envelope_only(profile.connect()?, *wrapping_key)?;
                custody.check().await?;
                Ok(Self::Ovh(custody))
            }
            VaultConfig::Local(key) => Ok(Self::Local(Box::new(LocalSecretEnvelope::new(key)?))),
            VaultConfig::Kms {
                region,
                wrapping_key,
            } => Ok(Self::Kms(KmsCustody::envelope_only(
                AwsKmsTransport::connect(region).await?,
                wrapping_key.clone(),
            )?)),
        }
    }
}
impl SecretEnvelope for VaultCustody {
    async fn seal(
        &self,
        context: EnvelopeContext,
        plain: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        match self {
            Self::Local(e) => e.seal(context, plain).await,
            Self::Kms(e) => e.seal(context, plain).await,
            Self::Ovh(e) => e.seal(context, plain).await,
        }
    }
    async fn open(
        &self,
        context: EnvelopeContext,
        cipher: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        match self {
            Self::Local(e) => e.open(context, cipher).await,
            Self::Kms(e) => e.open(context, cipher).await,
            Self::Ovh(e) => e.open(context, cipher).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn auth() -> AuthenticationConfig {
        AuthenticationConfig {
            admin_key: [1; 32],
            user_key: [2; 32],
            public_origin: "http://localhost:3002".into(),
            trusted_proxies: vec![],
        }
    }
    #[test]
    fn independent_local_custody_and_partial_config_fail_closed() {
        let mut env = std::collections::HashMap::from([
            ("CUSTOMER_ENVIRONMENT", "local".to_owned()),
            ("CUSTOMER_VAULT_BACKEND", "local_dev".to_owned()),
            (
                "CUSTOMER_VAULT_ENCRYPTION_KEY",
                URL_SAFE_NO_PAD.encode([3; 32]),
            ),
            (
                "CUSTOMER_SIGNING_ENCRYPTION_KEY",
                URL_SAFE_NO_PAD.encode([4; 32]),
            ),
        ]);
        assert!(matches!(
            VaultConfig::parse(&|k| env.get(k).cloned(), Some(&auth())).unwrap(),
            Some(VaultConfig::Local(_))
        ));
        for key in [[1; 32], [2; 32], [4; 32]] {
            env.insert("CUSTOMER_VAULT_ENCRYPTION_KEY", URL_SAFE_NO_PAD.encode(key));
            assert!(VaultConfig::parse(&|k| env.get(k).cloned(), Some(&auth())).is_err());
        }
        env.remove("CUSTOMER_VAULT_BACKEND");
        assert!(VaultConfig::parse(&|k| env.get(k).cloned(), Some(&auth())).is_err());
        assert!(VaultConfig::parse(&|_| None, None).unwrap().is_none());
    }
    #[test]
    fn kms_vault_needs_no_signing_keys_and_rejects_shared_wrapping_key() {
        let key = "arn:aws:kms:us-east-1:123456789012:key/abcdef";
        let mut env = std::collections::HashMap::from([
            ("CUSTOMER_VAULT_BACKEND", "aws_kms".to_owned()),
            ("CUSTOMER_VAULT_KMS_REGION", "us-east-1".to_owned()),
            ("CUSTOMER_VAULT_KMS_WRAPPING_KEY", key.to_owned()),
        ]);
        assert!(matches!(
            VaultConfig::parse(&|k| env.get(k).cloned(), Some(&auth())).unwrap(),
            Some(VaultConfig::Kms { .. })
        ));
        env.insert("CUSTOMER_KMS_WRAPPING_KEY", key.to_owned());
        assert!(VaultConfig::parse(&|k| env.get(k).cloned(), Some(&auth())).is_err());
    }
}
