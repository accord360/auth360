//! Explicit signing backend selection and bounded trusted hosted-UI origin.
use crate::{auth_config::AuthenticationConfig, bootstrap::setting, config::ConfigError};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_core_adapters::kms::key_arn;
/// Custody inputs are secret-bearing and deliberately not Debug/Serialize.
pub enum SigningConfig {
    /// Remote OVH custody with dedicated mounted mTLS credentials.
    Ovh {
        /// Scoped domain authentication.
        profile: crate::ovh_config::OvhConfig,
        /// Independent immutable wrapping key.
        wrapping_key: uuid::Uuid,
        /// Immutable signing allowlist.
        signing_keys: Vec<uuid::Uuid>,
        /// Trusted browser origin.
        ui_origin: Option<String>,
    },
    /// Explicit local development only; key never generated implicitly.
    Local {
        /// Operator-supplied AES wrapping key.
        key: [u8; 32],
        /// Explicit loopback-only provider fixture origin, local mode only.
        provider_fixture_origin: Option<String>,
        /// Optional trusted separate browser UI origin.
        ui_origin: Option<String>,
    },
    /// Production remote custody through workload credentials.
    Kms {
        /// Explicit region used by the SDK.
        region: String,
        /// Exact symmetric key ARN for contextual envelopes.
        wrapping_key: String,
        /// Exact allowed P-256 signing-key ARNs.
        signing_keys: Vec<String>,
        /// Optional trusted separate browser UI origin.
        ui_origin: Option<String>,
    },
}
impl SigningConfig {
    /// Rejects partial, mixed or unsafe custody rather than choosing a fallback.
    pub fn parse(
        get: &impl Fn(&str) -> Option<String>,
        auth: Option<&AuthenticationConfig>,
    ) -> Result<Option<Self>, ConfigError> {
        let backend = get("CUSTOMER_SIGNING_BACKEND");
        let provider_fixture_origin = get("CUSTOMER_PROVIDER_FIXTURE_ORIGIN");
        if let Some(origin) = &provider_fixture_origin
            && (backend.as_deref() != Some("local_dev")
                || get("CUSTOMER_ENVIRONMENT").as_deref() != Some("local")
                || crate::provider_network::ProviderNetwork::local_fixture(origin.clone()).is_err())
        {
            return Err(ConfigError("CUSTOMER_PROVIDER_FIXTURE_ORIGIN"));
        }
        let local = setting(get, "CUSTOMER_SIGNING_ENCRYPTION_KEY")?;
        let region = get("CUSTOMER_KMS_REGION");
        let wrapping = get("CUSTOMER_KMS_WRAPPING_KEY");
        let references = get("CUSTOMER_KMS_SIGNING_KEYS");
        if crate::ovh_config::present(get) && backend.as_deref() != Some("ovh_kms") {
            return Err(ConfigError("CUSTOMER_SIGNING_BACKEND"));
        }
        if backend.is_none() {
            if local.is_some() || region.is_some() || wrapping.is_some() || references.is_some() {
                return Err(ConfigError("CUSTOMER_SIGNING_BACKEND"));
            }
            return Ok(None);
        }
        let auth = auth.ok_or(ConfigError(
            "CUSTOMER_ADMIN_SESSION_KEY/CUSTOMER_USER_SESSION_KEY",
        ))?;
        let ui_origin = get("CUSTOMER_AUTH_UI_ORIGIN")
            .map(|origin| {
                let parsed =
                    url::Url::parse(&origin).map_err(|_| ConfigError("CUSTOMER_AUTH_UI_ORIGIN"))?;
                let loopback = match parsed.host() {
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    Some(url::Host::Domain("localhost")) => true,
                    _ => false,
                };
                if parsed.host().is_none()
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.path() != "/"
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || !(parsed.scheme() == "https"
                        || (parsed.scheme() == "http"
                            && loopback
                            && get("CUSTOMER_ENVIRONMENT").as_deref() == Some("local")))
                {
                    return Err(ConfigError("CUSTOMER_AUTH_UI_ORIGIN"));
                }
                let base = get("CUSTOMER_AUTH_UI_BASE_PATH").unwrap_or_default();
                if !valid_ui_base_path(&base) {
                    return Err(ConfigError("CUSTOMER_AUTH_UI_BASE_PATH"));
                }
                Ok(format!("{}{}", parsed.origin().ascii_serialization(), base))
            })
            .transpose()?;
        match backend.as_deref() {
            Some("ovh_kms") => {
                if local.is_some() || region.is_some() || wrapping.is_some() || references.is_some()
                {
                    return Err(ConfigError("CUSTOMER_SIGNING_BACKEND"));
                }
                let profile = crate::ovh_config::OvhConfig::parse(get)?;
                let wrapping_key = crate::ovh_config::key(
                    get("CUSTOMER_OVH_KMS_WRAPPING_KEY"),
                    "CUSTOMER_OVH_KMS_WRAPPING_KEY",
                )?;
                let signing_keys = get("CUSTOMER_OVH_KMS_SIGNING_KEYS")
                    .ok_or(ConfigError("CUSTOMER_OVH_KMS_SIGNING_KEYS"))?
                    .split(',')
                    .map(|v| {
                        crate::ovh_config::key(
                            Some(v.trim().to_owned()),
                            "CUSTOMER_OVH_KMS_SIGNING_KEYS",
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if signing_keys.is_empty()
                    || signing_keys.len() > 100
                    || signing_keys.contains(&wrapping_key)
                    || signing_keys
                        .iter()
                        .collect::<std::collections::HashSet<_>>()
                        .len()
                        != signing_keys.len()
                {
                    return Err(ConfigError("CUSTOMER_OVH_KMS_SIGNING_KEYS"));
                }
                Ok(Some(Self::Ovh {
                    profile,
                    wrapping_key,
                    signing_keys,
                    ui_origin,
                }))
            }
            Some("local_dev") => {
                if get("CUSTOMER_ENVIRONMENT").as_deref() != Some("local")
                    || region.is_some()
                    || wrapping.is_some()
                    || references.is_some()
                {
                    return Err(ConfigError("CUSTOMER_SIGNING_BACKEND"));
                }
                let key: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(local.ok_or(ConfigError("CUSTOMER_SIGNING_ENCRYPTION_KEY"))?)
                    .map_err(|_| ConfigError("CUSTOMER_SIGNING_ENCRYPTION_KEY"))?
                    .try_into()
                    .map_err(|_| ConfigError("CUSTOMER_SIGNING_ENCRYPTION_KEY"))?;
                if key == auth.admin_key || key == auth.user_key {
                    return Err(ConfigError("CUSTOMER_SIGNING_ENCRYPTION_KEY"));
                }
                Ok(Some(Self::Local {
                    key,
                    ui_origin,
                    provider_fixture_origin,
                }))
            }
            Some("aws_kms") => {
                if local.is_some() {
                    return Err(ConfigError("CUSTOMER_SIGNING_ENCRYPTION_KEY"));
                }
                let region = region
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 64
                            && s.bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    })
                    .ok_or(ConfigError("CUSTOMER_KMS_REGION"))?;
                let wrapping_key = wrapping
                    .filter(|s| key_arn(s))
                    .ok_or(ConfigError("CUSTOMER_KMS_WRAPPING_KEY"))?;
                let signing_keys: Vec<_> = references
                    .ok_or(ConfigError("CUSTOMER_KMS_SIGNING_KEYS"))?
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .collect();
                if signing_keys.is_empty()
                    || signing_keys.len() > 100
                    || signing_keys
                        .iter()
                        .any(|s| !key_arn(s) || *s == wrapping_key)
                {
                    return Err(ConfigError("CUSTOMER_KMS_SIGNING_KEYS"));
                }
                Ok(Some(Self::Kms {
                    region,
                    wrapping_key,
                    signing_keys,
                    ui_origin,
                }))
            }
            _ => Err(ConfigError("CUSTOMER_SIGNING_BACKEND")),
        }
    }
    /// Hosted UI is independent of machine-client protocol eligibility.
    pub fn ui_origin(&self) -> Option<&str> {
        match self {
            Self::Local { ui_origin, .. }
            | Self::Kms { ui_origin, .. }
            | Self::Ovh { ui_origin, .. } => ui_origin.as_deref(),
        }
    }
    /// Selects a production-safe network policy unless an explicit local fixture was validated.
    pub fn provider_network(&self) -> crate::provider_network::ProviderNetwork {
        match self {
            Self::Local {
                provider_fixture_origin: Some(origin),
                ..
            } => crate::provider_network::ProviderNetwork::local_fixture(origin.clone())
                .expect("validated fixture origin"),
            _ => crate::provider_network::ProviderNetwork::production(),
        }
    }
}

/// Only operator-selected managed UI mounts are accepted; never arbitrary URL paths.
pub(crate) fn valid_ui_base_path(path: &str) -> bool {
    path.is_empty()
        || path.strip_prefix("/customer-identity/").is_some_and(|id| {
            id == "platform-auth"
                || uuid::Uuid::parse_str(id).is_ok_and(|value| value.to_string() == id)
        })
}
