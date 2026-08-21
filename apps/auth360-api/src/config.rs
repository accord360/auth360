use std::{env, fmt, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use url::Url;

use crate::error::KernelError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnvironment {
    Development,
    Test,
    Production,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunicationMode {
    Disabled,
    DevelopmentLog,
}

impl RuntimeEnvironment {
    pub fn is_local(self) -> bool {
        matches!(self, Self::Development | Self::Test)
    }
}

#[derive(Clone)]
pub struct SecretKey(Arc<[u8; 32]>);

impl SecretKey {
    fn decode(name: &str, value: &str) -> Result<Self, KernelError> {
        let decoded = URL_SAFE_NO_PAD.decode(value).map_err(|_| {
            KernelError::configuration(format!("{name} must be unpadded base64url"))
        })?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
            KernelError::configuration(format!("{name} must decode to exactly 32 bytes"))
        })?;
        Ok(Self(Arc::new(bytes)))
    }

    pub fn expose_to_crypto(&self) -> &[u8; 32] {
        self.0.as_ref()
    }

    #[cfg(test)]
    pub fn for_tests(byte: u8) -> Self {
        Self(Arc::new([byte; 32]))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey([REDACTED])")
    }
}

#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub environment: RuntimeEnvironment,
    pub control_enabled: bool,
    pub client_secret_key: Option<SecretKey>,
    pub development_key_encryption_key: Option<SecretKey>,
    pub user_auth_argon2_concurrency: u32,
    pub public_ui_origin: Option<Url>,
    pub signup_verification_ttl_seconds: u32,
    pub invitation_ttl_seconds: u32,
    pub signup_attempts_per_hour: u32,
    pub communication_mode: CommunicationMode,
    pub unified_identity_enabled: bool,
    pub account_credential_pepper: Option<SecretKey>,
    pub account_session_key: Option<SecretKey>,
    /// Realm-plane keys. Separate values, not derived from the management ones: an identical
    /// password must not produce a verifiable hash across planes, and an identical session handle
    /// must not digest to the same verifier.
    pub realm_credential_pepper: Option<SecretKey>,
    pub realm_session_key: Option<SecretKey>,
    pub account_session_ttl_seconds: u32,
    pub account_auth_attempts_per_minute: u32,
}

impl SecurityConfig {
    pub fn disabled() -> Self {
        Self {
            environment: RuntimeEnvironment::Development,
            control_enabled: false,
            client_secret_key: None,
            development_key_encryption_key: None,
            user_auth_argon2_concurrency: 4,
            public_ui_origin: None,
            signup_verification_ttl_seconds: 1_800,
            invitation_ttl_seconds: 604_800,
            signup_attempts_per_hour: 10,
            communication_mode: CommunicationMode::Disabled,
            unified_identity_enabled: false,
            account_credential_pepper: None,
            account_session_key: None,
            realm_credential_pepper: None,
            realm_session_key: None,
            account_session_ttl_seconds: 28_800,
            account_auth_attempts_per_minute: 20,
        }
    }

    pub fn from_env() -> Result<Self, KernelError> {
        let environment = match env::var("AUTH360_ENV")
            .unwrap_or_else(|_| "development".into())
            .as_str()
        {
            "development" => RuntimeEnvironment::Development,
            "test" => RuntimeEnvironment::Test,
            "production" => RuntimeEnvironment::Production,
            _ => {
                return Err(KernelError::configuration(
                    "AUTH360_ENV must be development, test, or production",
                ));
            }
        };
        let control_enabled = parse_bool("AUTH360_CONTROL_ENABLED", false)?;
        let client_secret_key = optional_secret("AUTH360_CLIENT_SECRET_KEY")?
            .map(|value| SecretKey::decode("AUTH360_CLIENT_SECRET_KEY", &value))
            .transpose()?;
        let signing_backend = env::var("AUTH360_SIGNING_BACKEND").unwrap_or_else(|_| "none".into());
        let development_key_encryption_key = match signing_backend.as_str() {
            "none" => None,
            "local_dev" if environment.is_local() => {
                let value = required_secret("AUTH360_DEV_KEY_ENCRYPTION_KEY")?;
                Some(SecretKey::decode("AUTH360_DEV_KEY_ENCRYPTION_KEY", &value)?)
            }
            "local_dev" => {
                return Err(KernelError::configuration(
                    "local_dev signing backend is forbidden outside development/test",
                ));
            }
            _ => {
                return Err(KernelError::configuration(
                    "AUTH360_SIGNING_BACKEND must be none or local_dev",
                ));
            }
        };
        let user_auth_argon2_concurrency =
            parse_u32("AUTH360_USER_AUTH_ARGON2_CONCURRENCY", 4, 1, 64)?;
        let public_ui_origin = optional_secret("AUTH360_PUBLIC_UI_ORIGIN")?
            .map(|value| {
                Url::parse(&value).map_err(|_| {
                    KernelError::configuration("AUTH360_PUBLIC_UI_ORIGIN must be an absolute URL")
                })
            })
            .transpose()?;
        let signup_verification_ttl_seconds = parse_u32(
            "AUTH360_SIGNUP_VERIFICATION_TTL_SECONDS",
            1_800,
            300,
            86_400,
        )?;
        let invitation_ttl_seconds =
            parse_u32("AUTH360_INVITATION_TTL_SECONDS", 604_800, 3_600, 2_592_000)?;
        let signup_attempts_per_hour = parse_u32("AUTH360_SIGNUP_ATTEMPTS_PER_HOUR", 10, 1, 100)?;
        let communication_mode = match env::var("AUTH360_COMMUNICATION_MODE")
            .unwrap_or_else(|_| "disabled".into())
            .as_str()
        {
            "disabled" => CommunicationMode::Disabled,
            "development_log" => CommunicationMode::DevelopmentLog,
            _ => {
                return Err(KernelError::configuration(
                    "AUTH360_COMMUNICATION_MODE must be disabled or development_log",
                ));
            }
        };
        let unified_identity_enabled = parse_bool("AUTH360_UNIFIED_IDENTITY_ENABLED", false)?;
        let account_credential_pepper = optional_secret("AUTH360_ACCOUNT_CREDENTIAL_PEPPER")?
            .map(|value| SecretKey::decode("AUTH360_ACCOUNT_CREDENTIAL_PEPPER", &value))
            .transpose()?;
        let realm_credential_pepper = optional_secret("AUTH360_REALM_CREDENTIAL_PEPPER")?
            .map(|value| SecretKey::decode("AUTH360_REALM_CREDENTIAL_PEPPER", &value))
            .transpose()?;
        let realm_session_key = optional_secret("AUTH360_REALM_SESSION_KEY")?
            .map(|value| SecretKey::decode("AUTH360_REALM_SESSION_KEY", &value))
            .transpose()?;
        let account_session_key = optional_secret("AUTH360_ACCOUNT_SESSION_KEY")?
            .map(|value| SecretKey::decode("AUTH360_ACCOUNT_SESSION_KEY", &value))
            .transpose()?;
        let account_session_ttl_seconds =
            parse_u32("AUTH360_ACCOUNT_SESSION_TTL_SECONDS", 28_800, 300, 604_800)?;
        let account_auth_attempts_per_minute =
            parse_u32("AUTH360_ACCOUNT_AUTH_ATTEMPTS_PER_MINUTE", 20, 1, 1_000)?;

        let config = Self {
            environment,
            control_enabled,
            client_secret_key,
            development_key_encryption_key,
            user_auth_argon2_concurrency,
            public_ui_origin,
            signup_verification_ttl_seconds,
            invitation_ttl_seconds,
            signup_attempts_per_hour,
            communication_mode,
            unified_identity_enabled,
            account_credential_pepper,
            account_session_key,
            realm_credential_pepper,
            realm_session_key,
            account_session_ttl_seconds,
            account_auth_attempts_per_minute,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), KernelError> {
        if self.control_enabled && !self.unified_identity_enabled {
            return Err(KernelError::configuration(
                "control plane requires unified identity",
            ));
        }
        if self.unified_identity_enabled {
            if !self.control_enabled
                || self.client_secret_key.is_none()
                || self.account_credential_pepper.is_none()
                || self.account_session_key.is_none()
                || self.public_ui_origin.is_none()
                || self.communication_mode == CommunicationMode::Disabled
            {
                return Err(KernelError::configuration(
                    "unified identity requires the control plane, verifier key, Account credential pepper, Account Session key, public UI origin, and communication delivery",
                ));
            }
            if self.environment == RuntimeEnvironment::Production
                && self.communication_mode == CommunicationMode::DevelopmentLog
            {
                return Err(KernelError::configuration(
                    "development communication logging is forbidden in production",
                ));
            }
            let origin = self.public_ui_origin.as_ref().expect("checked above");
            let secure = origin.scheme() == "https"
                || (self.environment.is_local()
                    && origin.scheme() == "http"
                    && matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "::1")));
            if !secure
                || origin.host_str().is_none()
                || origin.query().is_some()
                || origin.fragment().is_some()
                || origin.path() != "/"
                || !origin.username().is_empty()
                || origin.password().is_some()
            {
                return Err(KernelError::configuration(
                    "public UI origin must be trusted HTTPS (or loopback HTTP locally) without path credentials, query, or fragment",
                ));
            }
        }
        if self.control_enabled && self.client_secret_key.is_none() {
            return Err(KernelError::configuration(
                "control plane requires AUTH360_CLIENT_SECRET_KEY",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn for_tests(_token: &str) -> Self {
        Self {
            environment: RuntimeEnvironment::Test,
            control_enabled: true,
            client_secret_key: Some(SecretKey::for_tests(7)),
            development_key_encryption_key: Some(SecretKey::for_tests(11)),
            user_auth_argon2_concurrency: 4,
            public_ui_origin: Some(Url::parse("http://localhost:3000/").unwrap()),
            signup_verification_ttl_seconds: 1_800,
            invitation_ttl_seconds: 604_800,
            signup_attempts_per_hour: 10,
            communication_mode: CommunicationMode::DevelopmentLog,
            unified_identity_enabled: true,
            account_credential_pepper: Some(SecretKey::for_tests(29)),
            account_session_key: Some(SecretKey::for_tests(31)),
            realm_credential_pepper: Some(SecretKey::for_tests(37)),
            realm_session_key: Some(SecretKey::for_tests(41)),
            account_session_ttl_seconds: 28_800,
            account_auth_attempts_per_minute: 20,
        }
    }
}

fn parse_u32(name: &str, default: u32, minimum: u32, maximum: u32) -> Result<u32, KernelError> {
    let value = match env::var(name) {
        Ok(value) => value
            .parse::<u32>()
            .map_err(|_| KernelError::configuration(format!("{name} must be an integer")))?,
        Err(env::VarError::NotPresent) => default,
        Err(_) => {
            return Err(KernelError::configuration(format!(
                "{name} is not valid Unicode"
            )));
        }
    };
    if !(minimum..=maximum).contains(&value) {
        return Err(KernelError::configuration(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(value)
}

fn parse_bool(name: &str, default: bool) -> Result<bool, KernelError> {
    match env::var(name) {
        Ok(value) if value == "true" => Ok(true),
        Ok(value) if value == "false" => Ok(false),
        Ok(_) => Err(KernelError::configuration(format!(
            "{name} must be true or false"
        ))),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(KernelError::configuration(format!(
            "{name} is not valid Unicode"
        ))),
    }
}

fn optional_secret(name: &str) -> Result<Option<String>, KernelError> {
    match env::var(name) {
        Ok(value) if value.is_empty() => Err(KernelError::configuration(format!(
            "{name} must not be empty when set"
        ))),
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(KernelError::configuration(format!(
            "{name} is not valid Unicode"
        ))),
    }
}

fn required_secret(name: &str) -> Result<String, KernelError> {
    optional_secret(name)?.ok_or_else(|| KernelError::configuration(format!("{name} is required")))
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{CommunicationMode, RuntimeEnvironment, SecretKey, SecurityConfig};

    #[test]
    fn secret_keys_are_redacted() {
        assert!(!format!("{:?}", SecretKey::for_tests(9)).contains('9'));
    }

    #[test]
    fn control_plane_requires_unified_identity() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        config.unified_identity_enabled = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn unified_identity_is_disabled_by_default_and_requires_complete_keys() {
        assert!(!SecurityConfig::disabled().unified_identity_enabled);

        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        config.unified_identity_enabled = true;
        assert!(config.validate().is_ok());

        config.account_session_key = None;
        assert!(config.validate().is_err());
        config.account_session_key = Some(SecretKey::for_tests(31));
        config.account_credential_pepper = None;
        assert!(config.validate().is_err());

        config.account_credential_pepper = Some(SecretKey::for_tests(29));
        config.public_ui_origin = Some(Url::parse("http://console.example/").unwrap());
        assert!(config.validate().is_err());

        config.public_ui_origin = Some(Url::parse("http://localhost:3000/").unwrap());
        config.environment = RuntimeEnvironment::Production;
        assert!(config.validate().is_err());
        config.communication_mode = CommunicationMode::Disabled;
        assert!(config.validate().is_err());
    }
}
