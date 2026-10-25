//! Non-secret, pinned KMS key references. Aliases cannot silently change wire key identity.
use crate::error::KernelError;
#[derive(Clone, Debug)]
pub struct CustodyConfig {
    pub region: String,
    pub signing_keys: Vec<String>,
    pub wrapping_keys: Vec<String>,
}
impl CustodyConfig {
    pub fn from_env() -> Result<Self, KernelError> {
        let region = std::env::var("AUTH360_KMS_REGION")
            .map_err(|_| KernelError::configuration("AUTH360_KMS_REGION is required"))?;
        let read = |name: &str| -> Result<Vec<String>, KernelError> {
            let raw = std::env::var(name)
                .map_err(|_| KernelError::configuration(format!("{name} is required")))?;
            let keys: Vec<String> = raw.split(',').map(|key| key.trim().to_owned()).collect();
            if keys.is_empty()
                || keys.len() > 256
                || keys.iter().any(|key| !valid_key_arn(key))
                || keys.iter().collect::<std::collections::HashSet<_>>().len() != keys.len()
            {
                return Err(KernelError::configuration(format!(
                    "{name} requires distinct immutable KMS key ARNs"
                )));
            }
            Ok(keys)
        };
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(KernelError::configuration("invalid KMS region"));
        }
        let config = Self {
            region,
            signing_keys: read("AUTH360_KMS_SIGNING_KEY_ARNS")?,
            wrapping_keys: read("AUTH360_KMS_WRAPPING_KEY_ARNS")?,
        };
        config.validate()?;
        Ok(config)
    }
    pub(crate) fn validate(&self) -> Result<(), KernelError> {
        for keys in [&self.signing_keys, &self.wrapping_keys] {
            if keys.is_empty()
                || keys.len() > 256
                || keys.iter().any(|key| {
                    !valid_key_arn(key) || key.split(':').nth(3) != Some(self.region.as_str())
                })
                || keys.iter().collect::<std::collections::HashSet<_>>().len() != keys.len()
            {
                return Err(KernelError::configuration(
                    "custody requires distinct immutable key ARNs in the configured region",
                ));
            }
        }
        if self
            .signing_keys
            .iter()
            .any(|key| self.wrapping_keys.contains(key))
        {
            return Err(KernelError::configuration(
                "signing and wrapping keys must be distinct",
            ));
        }
        Ok(())
    }
}
pub(crate) fn valid_key_arn(key: &str) -> bool {
    let parts: Vec<_> = key.split(':').collect();
    parts.len() == 6
        && matches!(parts[0], "arn")
        && matches!(parts[1], "aws" | "aws-us-gov" | "aws-cn")
        && parts[2] == "kms"
        && !parts[3].is_empty()
        && parts[4].len() == 12
        && parts[4].bytes().all(|b| b.is_ascii_digit())
        && parts[5].starts_with("key/")
        && parts[5].len() > 4
        && key.len() <= 2048
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":/-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_key_configuration_rejects_aliases_regions_and_shared_keys() {
        let mut config = CustodyConfig {
            region: "us-east-1".into(),
            signing_keys: vec!["arn:aws:kms:us-east-1:123456789012:key/sign".into()],
            wrapping_keys: vec!["arn:aws:kms:us-east-1:123456789012:key/wrap".into()],
        };
        assert!(config.validate().is_ok());
        config.wrapping_keys = config.signing_keys.clone();
        assert!(config.validate().is_err());
        config.wrapping_keys = vec!["arn:aws:kms:us-west-2:123456789012:key/wrap".into()];
        assert!(config.validate().is_err());
        config.wrapping_keys = vec!["arn:aws:kms:us-east-1:123456789012:alias/wrap".into()];
        assert!(config.validate().is_err());
    }
}
