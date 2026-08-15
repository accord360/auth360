use std::{env, fmt, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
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
pub struct SecretString(Arc<str>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Result<Self, KernelError> {
        let value = value.into();
        if value.len() < 32 {
            return Err(KernelError::configuration(
                "administrator credential must contain at least 32 bytes",
            ));
        }
        Ok(Self(Arc::from(value)))
    }

    pub fn matches(&self, candidate: &[u8]) -> bool {
        let expected = self.0.as_bytes();
        expected.len() == candidate.len() && bool::from(expected.ct_eq(candidate))
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretString([REDACTED])")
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
    pub bootstrap_admin: Option<SecretString>,
    pub client_secret_key: Option<SecretKey>,
    pub development_key_encryption_key: Option<SecretKey>,
    pub operator_access_enabled: bool,
    pub operator_realm_id: Option<String>,
    pub console_login_url: Option<Url>,
    pub management_audience: Option<String>,
    pub authorization_code_ttl_seconds: u32,
    pub access_token_ttl_seconds: u32,
    pub refresh_token_ttl_seconds: u32,
    pub session_ttl_seconds: u32,
    pub credential_pepper: Option<SecretKey>,
    pub principal_identity_enabled: bool,
    pub user_credential_pepper: Option<SecretKey>,
    pub user_authentication_enabled: bool,
    pub user_session_key: Option<SecretKey>,
    pub hosted_login_base: Option<Url>,
    pub user_auth_interaction_ttl_seconds: u32,
    pub user_session_idle_ttl_seconds: u32,
    pub user_session_absolute_ttl_seconds: u32,
    pub user_session_activity_update_seconds: u32,
    pub user_auth_attempts_per_minute: u32,
    pub user_auth_argon2_concurrency: u32,
    pub legacy_bootstrap_enabled: bool,
    pub console_session_vault_enabled: bool,
    pub console_session_key: Option<SecretKey>,
    pub console_login_ttl_seconds: u32,
    pub console_session_ttl_seconds: u32,
    pub console_access_token_ttl_seconds: u32,
    pub customer_signup_enabled: bool,
    pub public_ui_origin: Option<Url>,
    pub signup_verification_ttl_seconds: u32,
    pub invitation_ttl_seconds: u32,
    pub signup_attempts_per_hour: u32,
    pub communication_mode: CommunicationMode,
    pub unified_identity_enabled: bool,
    pub account_credential_pepper: Option<SecretKey>,
    pub account_session_key: Option<SecretKey>,
    pub account_session_ttl_seconds: u32,
    pub account_auth_attempts_per_minute: u32,
}

impl SecurityConfig {
    pub fn disabled() -> Self {
        Self {
            environment: RuntimeEnvironment::Development,
            control_enabled: false,
            bootstrap_admin: None,
            client_secret_key: None,
            development_key_encryption_key: None,
            operator_access_enabled: false,
            operator_realm_id: None,
            console_login_url: None,
            management_audience: None,
            authorization_code_ttl_seconds: 60,
            access_token_ttl_seconds: 600,
            refresh_token_ttl_seconds: 86_400,
            session_ttl_seconds: 28_800,
            credential_pepper: None,
            principal_identity_enabled: false,
            user_credential_pepper: None,
            user_authentication_enabled: false,
            user_session_key: None,
            hosted_login_base: None,
            user_auth_interaction_ttl_seconds: 300,
            user_session_idle_ttl_seconds: 1_800,
            user_session_absolute_ttl_seconds: 28_800,
            user_session_activity_update_seconds: 60,
            user_auth_attempts_per_minute: 20,
            user_auth_argon2_concurrency: 4,
            legacy_bootstrap_enabled: false,
            console_session_vault_enabled: false,
            console_session_key: None,
            console_login_ttl_seconds: 300,
            console_session_ttl_seconds: 28_800,
            console_access_token_ttl_seconds: 60,
            customer_signup_enabled: false,
            public_ui_origin: None,
            signup_verification_ttl_seconds: 1_800,
            invitation_ttl_seconds: 604_800,
            signup_attempts_per_hour: 10,
            communication_mode: CommunicationMode::Disabled,
            unified_identity_enabled: false,
            account_credential_pepper: None,
            account_session_key: None,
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
        let operator_access_enabled = parse_bool("AUTH360_OPERATOR_ACCESS_ENABLED", false)?;
        let legacy_bootstrap_enabled = parse_bool("AUTH360_LEGACY_BOOTSTRAP_ENABLED", false)?;
        let bootstrap_admin = optional_secret("AUTH360_BOOTSTRAP_ADMIN_TOKEN")?
            .map(SecretString::new)
            .transpose()?;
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
        let operator_realm_id = optional_secret("AUTH360_OPERATOR_REALM_ID")?;
        let console_login_url = optional_secret("AUTH360_CONSOLE_LOGIN_URL")?
            .map(|value| {
                Url::parse(&value).map_err(|_| {
                    KernelError::configuration("AUTH360_CONSOLE_LOGIN_URL must be an absolute URL")
                })
            })
            .transpose()?;
        let management_audience = optional_secret("AUTH360_MANAGEMENT_AUDIENCE")?;
        let authorization_code_ttl_seconds =
            parse_u32("AUTH360_AUTHORIZATION_CODE_TTL_SECONDS", 60, 30, 300)?;
        let access_token_ttl_seconds =
            parse_u32("AUTH360_ACCESS_TOKEN_TTL_SECONDS", 600, 60, 3600)?;
        let refresh_token_ttl_seconds =
            parse_u32("AUTH360_REFRESH_TOKEN_TTL_SECONDS", 86_400, 300, 2_592_000)?;
        let session_ttl_seconds = parse_u32("AUTH360_SESSION_TTL_SECONDS", 28_800, 300, 604_800)?;
        let credential_pepper = optional_secret("AUTH360_OPERATOR_CREDENTIAL_PEPPER")?
            .map(|value| SecretKey::decode("AUTH360_OPERATOR_CREDENTIAL_PEPPER", &value))
            .transpose()?;
        let principal_identity_enabled = parse_bool("AUTH360_PRINCIPAL_IDENTITY_ENABLED", false)?;
        let user_credential_pepper = optional_secret("AUTH360_USER_CREDENTIAL_PEPPER")?
            .map(|value| SecretKey::decode("AUTH360_USER_CREDENTIAL_PEPPER", &value))
            .transpose()?;
        let user_authentication_enabled = parse_bool("AUTH360_USER_AUTHENTICATION_ENABLED", false)?;
        let user_session_key = optional_secret("AUTH360_USER_SESSION_KEY")?
            .map(|value| SecretKey::decode("AUTH360_USER_SESSION_KEY", &value))
            .transpose()?;
        let hosted_login_base = optional_secret("AUTH360_HOSTED_LOGIN_BASE")?
            .map(|value| {
                Url::parse(&value).map_err(|_| {
                    KernelError::configuration("AUTH360_HOSTED_LOGIN_BASE must be an absolute URL")
                })
            })
            .transpose()?;
        let user_auth_interaction_ttl_seconds =
            parse_u32("AUTH360_USER_AUTH_INTERACTION_TTL_SECONDS", 300, 60, 600)?;
        let user_session_idle_ttl_seconds =
            parse_u32("AUTH360_USER_SESSION_IDLE_TTL_SECONDS", 1_800, 300, 86_400)?;
        let user_session_absolute_ttl_seconds = parse_u32(
            "AUTH360_USER_SESSION_ABSOLUTE_TTL_SECONDS",
            28_800,
            900,
            604_800,
        )?;
        let user_session_activity_update_seconds = parse_u32(
            "AUTH360_USER_SESSION_ACTIVITY_UPDATE_SECONDS",
            60,
            30,
            3_600,
        )?;
        let user_auth_attempts_per_minute =
            parse_u32("AUTH360_USER_AUTH_ATTEMPTS_PER_MINUTE", 20, 1, 1_000)?;
        let user_auth_argon2_concurrency =
            parse_u32("AUTH360_USER_AUTH_ARGON2_CONCURRENCY", 4, 1, 64)?;
        let console_session_vault_enabled =
            parse_bool("AUTH360_CONSOLE_SESSION_VAULT_ENABLED", false)?;
        let console_session_key = optional_secret("AUTH360_CONSOLE_SESSION_KEY")?
            .map(|value| SecretKey::decode("AUTH360_CONSOLE_SESSION_KEY", &value))
            .transpose()?;
        let console_login_ttl_seconds =
            parse_u32("AUTH360_CONSOLE_LOGIN_TTL_SECONDS", 300, 60, 600)?;
        let console_session_ttl_seconds =
            parse_u32("AUTH360_CONSOLE_SESSION_TTL_SECONDS", 28_800, 300, 604_800)?;
        let console_access_token_ttl_seconds =
            parse_u32("AUTH360_CONSOLE_ACCESS_TOKEN_TTL_SECONDS", 60, 30, 300)?;
        let customer_signup_enabled = parse_bool("AUTH360_CUSTOMER_SIGNUP_ENABLED", false)?;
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
            bootstrap_admin,
            client_secret_key,
            development_key_encryption_key,
            operator_access_enabled,
            operator_realm_id,
            console_login_url,
            management_audience,
            authorization_code_ttl_seconds,
            access_token_ttl_seconds,
            refresh_token_ttl_seconds,
            session_ttl_seconds,
            credential_pepper,
            principal_identity_enabled,
            user_credential_pepper,
            user_authentication_enabled,
            user_session_key,
            hosted_login_base,
            user_auth_interaction_ttl_seconds,
            user_session_idle_ttl_seconds,
            user_session_absolute_ttl_seconds,
            user_session_activity_update_seconds,
            user_auth_attempts_per_minute,
            user_auth_argon2_concurrency,
            legacy_bootstrap_enabled,
            console_session_vault_enabled,
            console_session_key,
            console_login_ttl_seconds,
            console_session_ttl_seconds,
            console_access_token_ttl_seconds,
            customer_signup_enabled,
            public_ui_origin,
            signup_verification_ttl_seconds,
            invitation_ttl_seconds,
            signup_attempts_per_hour,
            communication_mode,
            unified_identity_enabled,
            account_credential_pepper,
            account_session_key,
            account_session_ttl_seconds,
            account_auth_attempts_per_minute,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), KernelError> {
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
        }
        if self.customer_signup_enabled {
            if !self.operator_access_enabled
                || self.credential_pepper.is_none()
                || self.public_ui_origin.is_none()
                || self.communication_mode == CommunicationMode::Disabled
            {
                return Err(KernelError::configuration(
                    "customer signup requires operator access, credential pepper, public UI origin, and communication delivery",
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
        if self.control_enabled
            && self.environment == RuntimeEnvironment::Production
            && !self.operator_access_enabled
            && !self.unified_identity_enabled
        {
            return Err(KernelError::configuration(
                "production control plane requires operator access",
            ));
        }
        if self.control_enabled
            && self.bootstrap_admin.is_none()
            && !self.operator_access_enabled
            && !self.unified_identity_enabled
        {
            return Err(KernelError::configuration(
                "control plane requires AUTH360_BOOTSTRAP_ADMIN_TOKEN",
            ));
        }
        if self.legacy_bootstrap_enabled && self.environment == RuntimeEnvironment::Production {
            return Err(KernelError::configuration(
                "legacy broad bootstrap is forbidden in production",
            ));
        }
        if self.legacy_bootstrap_enabled
            && (!self.control_enabled || self.bootstrap_admin.is_none())
        {
            return Err(KernelError::configuration(
                "legacy bootstrap requires the control plane and bootstrap credential",
            ));
        }
        if self.console_session_vault_enabled && !self.operator_access_enabled {
            return Err(KernelError::configuration(
                "console session vault requires operator access",
            ));
        }
        if self.principal_identity_enabled
            && (!self.control_enabled || self.user_credential_pepper.is_none())
        {
            return Err(KernelError::configuration(
                "principal identity requires the control plane and AUTH360_USER_CREDENTIAL_PEPPER",
            ));
        }
        if self.user_authentication_enabled {
            if !self.principal_identity_enabled
                || self.user_credential_pepper.is_none()
                || self.user_session_key.is_none()
                || self.hosted_login_base.is_none()
            {
                return Err(KernelError::configuration(
                    "User authentication requires principal identity, credential pepper, Session key, and hosted-login base",
                ));
            }
            if self.user_session_idle_ttl_seconds > self.user_session_absolute_ttl_seconds
                || self.user_session_activity_update_seconds >= self.user_session_idle_ttl_seconds
            {
                return Err(KernelError::configuration(
                    "User Session lifetimes must keep activity updates below idle expiry and idle expiry within absolute expiry",
                ));
            }
            let hosted = self.hosted_login_base.as_ref().expect("checked above");
            let secure = hosted.scheme() == "https"
                || (self.environment.is_local()
                    && hosted.scheme() == "http"
                    && matches!(hosted.host_str(), Some("localhost" | "127.0.0.1" | "::1")));
            if !secure
                || hosted.host_str().is_none()
                || hosted.query().is_some()
                || hosted.fragment().is_some()
                || !hosted.username().is_empty()
                || hosted.password().is_some()
            {
                return Err(KernelError::configuration(
                    "hosted-login base must be trusted HTTPS (or loopback HTTP locally) without userinfo, query, or fragment",
                ));
            }
        }
        if !self.operator_access_enabled {
            return Ok(());
        }
        if !self.control_enabled {
            return Err(KernelError::configuration(
                "operator access requires the control plane",
            ));
        }
        let realm_id = self.operator_realm_id.as_deref().unwrap_or_default();
        let audience = self.management_audience.as_deref().unwrap_or_default();
        if !realm_id.starts_with("rlm_")
            || realm_id.len() > 128
            || audience.is_empty()
            || audience.len() > 256
            || audience.chars().any(char::is_whitespace)
            || self.console_login_url.is_none()
            || self.credential_pepper.is_none()
        {
            return Err(KernelError::configuration(
                "operator access requires a valid control realm, console login URL, management audience, and credential pepper",
            ));
        }
        if !(30..=300).contains(&self.authorization_code_ttl_seconds)
            || !(60..=3_600).contains(&self.access_token_ttl_seconds)
            || !(300..=2_592_000).contains(&self.refresh_token_ttl_seconds)
            || !(300..=604_800).contains(&self.session_ttl_seconds)
            || self.access_token_ttl_seconds > self.session_ttl_seconds
        {
            return Err(KernelError::configuration(
                "operator access lifetimes are outside their bounded ranges",
            ));
        }
        if self.console_session_vault_enabled
            && (self.console_session_key.is_none()
                || !(60..=600).contains(&self.console_login_ttl_seconds)
                || !(300..=604_800).contains(&self.console_session_ttl_seconds)
                || self.console_session_ttl_seconds > self.session_ttl_seconds
                || !(30..=300).contains(&self.console_access_token_ttl_seconds)
                || self.console_access_token_ttl_seconds > self.access_token_ttl_seconds)
        {
            return Err(KernelError::configuration(
                "console session vault requires a key and bounded lifetimes no longer than operator access",
            ));
        }
        let login_url = self.console_login_url.as_ref().expect("checked above");
        let secure = login_url.scheme() == "https"
            || (self.environment.is_local()
                && login_url.scheme() == "http"
                && matches!(
                    login_url.host_str(),
                    Some("localhost" | "127.0.0.1" | "::1")
                ));
        if !secure
            || login_url.host_str().is_none()
            || login_url.fragment().is_some()
            || !login_url.username().is_empty()
            || login_url.password().is_some()
        {
            return Err(KernelError::configuration(
                "console login URL must be trusted HTTPS (or loopback HTTP locally) without userinfo or fragment",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn for_tests(token: &str) -> Self {
        Self {
            environment: RuntimeEnvironment::Test,
            control_enabled: true,
            bootstrap_admin: Some(SecretString::new(token).expect("test token is long enough")),
            client_secret_key: Some(SecretKey::for_tests(7)),
            development_key_encryption_key: Some(SecretKey::for_tests(11)),
            operator_access_enabled: true,
            operator_realm_id: Some("rlm_control".into()),
            console_login_url: Some(Url::parse("http://localhost:3000/login").unwrap()),
            management_audience: Some("auth360-management".into()),
            authorization_code_ttl_seconds: 60,
            access_token_ttl_seconds: 600,
            refresh_token_ttl_seconds: 86_400,
            session_ttl_seconds: 28_800,
            credential_pepper: Some(SecretKey::for_tests(13)),
            principal_identity_enabled: true,
            user_credential_pepper: Some(SecretKey::for_tests(19)),
            user_authentication_enabled: true,
            user_session_key: Some(SecretKey::for_tests(23)),
            hosted_login_base: Some(Url::parse("http://localhost:3000/login").unwrap()),
            user_auth_interaction_ttl_seconds: 300,
            user_session_idle_ttl_seconds: 1_800,
            user_session_absolute_ttl_seconds: 28_800,
            user_session_activity_update_seconds: 60,
            user_auth_attempts_per_minute: 20,
            user_auth_argon2_concurrency: 4,
            legacy_bootstrap_enabled: true,
            console_session_vault_enabled: true,
            console_session_key: Some(SecretKey::for_tests(17)),
            console_login_ttl_seconds: 300,
            console_session_ttl_seconds: 28_800,
            console_access_token_ttl_seconds: 60,
            customer_signup_enabled: false,
            public_ui_origin: Some(Url::parse("http://localhost:3000/").unwrap()),
            signup_verification_ttl_seconds: 1_800,
            invitation_ttl_seconds: 604_800,
            signup_attempts_per_hour: 10,
            communication_mode: CommunicationMode::DevelopmentLog,
            unified_identity_enabled: false,
            account_credential_pepper: Some(SecretKey::for_tests(29)),
            account_session_key: Some(SecretKey::for_tests(31)),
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

    use super::{CommunicationMode, RuntimeEnvironment, SecretKey, SecretString, SecurityConfig};

    #[test]
    fn secrets_are_redacted_and_compared_exactly() {
        let secret = SecretString::new("01234567890123456789012345678901").unwrap();
        assert!(secret.matches(b"01234567890123456789012345678901"));
        assert!(!secret.matches(b"01234567890123456789012345678900"));
        assert!(!format!("{secret:?}").contains("012345"));
        assert!(!format!("{:?}", SecretKey::for_tests(9)).contains('9'));
    }

    #[test]
    fn operator_access_configuration_fails_closed() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        assert!(config.validate().is_ok());

        config.environment = RuntimeEnvironment::Production;
        config.legacy_bootstrap_enabled = true;
        assert!(config.validate().is_err());

        config.environment = RuntimeEnvironment::Development;
        config.legacy_bootstrap_enabled = false;
        config.console_login_url = Some(Url::parse("http://console.example/login").unwrap());
        assert!(config.validate().is_err());

        config.console_login_url = Some(Url::parse("http://localhost:3000/login").unwrap());
        config.credential_pepper = None;
        assert!(config.validate().is_err());

        config.credential_pepper = Some(SecretKey::for_tests(13));
        config.access_token_ttl_seconds = config.session_ttl_seconds + 1;
        assert!(config.validate().is_err());

        config.access_token_ttl_seconds = 600;
        config.operator_realm_id = Some("wrong".into());
        assert!(config.validate().is_err());

        config.operator_realm_id = Some("rlm_control".into());
        config.bootstrap_admin = None;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn production_control_plane_requires_operator_access() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        config.environment = RuntimeEnvironment::Production;
        config.operator_access_enabled = false;
        config.legacy_bootstrap_enabled = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn customer_signup_is_disabled_by_default_and_log_delivery_fails_closed_in_production() {
        assert!(!SecurityConfig::disabled().customer_signup_enabled);
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        config.customer_signup_enabled = true;
        config.communication_mode = CommunicationMode::DevelopmentLog;
        assert!(config.validate().is_ok());
        config.environment = RuntimeEnvironment::Production;
        config.legacy_bootstrap_enabled = false;
        assert!(config.validate().is_err());
        config.communication_mode = CommunicationMode::Disabled;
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
    }

    #[test]
    fn console_session_vault_configuration_fails_closed() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        assert!(config.validate().is_ok());

        config.console_session_key = None;
        assert!(config.validate().is_err());

        config.console_session_key = Some(SecretKey::for_tests(17));
        config.console_session_ttl_seconds = config.session_ttl_seconds + 1;
        assert!(config.validate().is_err());

        config.console_session_ttl_seconds = config.session_ttl_seconds;
        config.console_access_token_ttl_seconds = config.access_token_ttl_seconds + 1;
        assert!(config.validate().is_err());

        config.console_access_token_ttl_seconds = 60;
        config.operator_access_enabled = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn principal_identity_requires_a_separate_user_credential_pepper() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        assert!(config.validate().is_ok());

        config.user_credential_pepper = None;
        assert!(config.validate().is_err());

        config.user_credential_pepper = Some(SecretKey::for_tests(19));
        config.control_enabled = false;
        assert!(config.validate().is_err());

        config.principal_identity_enabled = false;
        assert!(config.validate().is_err());
        config.operator_access_enabled = false;
        config.console_session_vault_enabled = false;
        config.legacy_bootstrap_enabled = false;
        config.user_authentication_enabled = false;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn user_authentication_configuration_is_complete_and_bounded() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        assert!(config.validate().is_ok());

        config.user_session_key = None;
        assert!(config.validate().is_err());
        config.user_session_key = Some(SecretKey::for_tests(23));

        config.hosted_login_base = Some(Url::parse("http://login.example/login").unwrap());
        assert!(config.validate().is_err());
        config.hosted_login_base = Some(Url::parse("http://localhost:3000/login").unwrap());

        config.user_session_idle_ttl_seconds = config.user_session_absolute_ttl_seconds + 1;
        assert!(config.validate().is_err());
        config.user_session_idle_ttl_seconds = 1_800;

        config.user_session_activity_update_seconds = config.user_session_idle_ttl_seconds;
        assert!(config.validate().is_err());
        config.user_session_activity_update_seconds = 60;

        config.principal_identity_enabled = false;
        assert!(config.validate().is_err());
        config.user_authentication_enabled = false;
        assert!(config.validate().is_ok());
    }
}
