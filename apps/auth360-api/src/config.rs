use std::{env, fmt, fs, sync::Arc};

use argon2::PasswordHash;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use url::Url;

use crate::{domain::validate_slug, error::KernelError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnvironment {
    /// A developer workstation. One-time verification URLs are written only to
    /// this process's console so local signup can be exercised without mail.
    Local,
    /// A shared development deployment.
    Dev,
    /// A pre-production quality-assurance deployment.
    Qa,
    /// The production deployment.
    Prod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunicationMode {
    Disabled,
    DevelopmentLog,
}

/// The product boundary selected at process start.
///
/// This deliberately replaces the pair of independent legacy enable flags.  A pair could express
/// a nonsensical half-enabled deployment, while an enum makes every route composition and
/// readiness decision answer the same question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentMode {
    Standalone,
    Managed,
}

impl DeploymentMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Managed => "managed",
        }
    }
}

/// One-time administrator inputs, kept out of debug output and every serialized surface.
///
/// The verifier is intentionally accepted rather than a plaintext password.  The deployment
/// operator generates it out of band with the management credential pepper, and Auth360 stores
/// only that verifier during bootstrap.
#[derive(Clone)]
pub struct BootstrapCredentials {
    identifier: Arc<str>,
    password_verifier: Arc<str>,
}

impl BootstrapCredentials {
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    pub fn password_verifier(&self) -> &str {
        &self.password_verifier
    }

    #[cfg(test)]
    pub(crate) fn for_tests(
        identifier: impl Into<Arc<str>>,
        password_verifier: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            identifier: identifier.into(),
            password_verifier: password_verifier.into(),
        }
    }
}

impl fmt::Debug for BootstrapCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BootstrapCredentials([REDACTED])")
    }
}

impl RuntimeEnvironment {
    pub fn is_local(self) -> bool {
        matches!(self, Self::Local)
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
    pub deployment_mode: DeploymentMode,
    /// The globally unique Realm selector used only by the standalone product boundary.
    pub standalone_realm_slug: Option<String>,
    pub bootstrap_credentials: Option<BootstrapCredentials>,
    pub client_secret_key: Option<SecretKey>,
    pub development_key_encryption_key: Option<SecretKey>,
    pub user_auth_argon2_concurrency: u32,
    pub public_ui_origin: Option<Url>,
    /// The public origin that terminates or forwards OAuth and discovery traffic to this API.
    /// It is deliberately separate from `public_ui_origin`: an administration console may live on
    /// a different origin or port from the authorization server.
    pub public_protocol_origin: Option<Url>,
    pub signup_verification_ttl_seconds: u32,
    pub invitation_ttl_seconds: u32,
    pub signup_attempts_per_hour: u32,
    pub communication_mode: CommunicationMode,
    pub account_credential_pepper: Option<SecretKey>,
    pub account_session_key: Option<SecretKey>,
    /// Realm-plane keys. Separate values, not derived from the management ones: an identical
    /// password must not produce a verifiable hash across planes, and an identical session handle
    /// must not digest to the same verifier.
    pub realm_credential_pepper: Option<SecretKey>,
    pub realm_session_key: Option<SecretKey>,
    pub account_session_ttl_seconds: u32,
    pub account_auth_attempts_per_minute: u32,
    pub custody: Option<crate::custody_config::CustodyConfig>,
    pub identity_cleanup: crate::lifecycle::CleanupConfig,
}

impl SecurityConfig {
    pub fn disabled() -> Self {
        Self {
            environment: RuntimeEnvironment::Local,
            deployment_mode: DeploymentMode::Managed,
            standalone_realm_slug: None,
            bootstrap_credentials: None,
            client_secret_key: None,
            development_key_encryption_key: None,
            user_auth_argon2_concurrency: 4,
            public_ui_origin: None,
            public_protocol_origin: None,
            signup_verification_ttl_seconds: 1_800,
            invitation_ttl_seconds: 604_800,
            signup_attempts_per_hour: 10,
            communication_mode: CommunicationMode::Disabled,
            account_credential_pepper: None,
            account_session_key: None,
            realm_credential_pepper: None,
            realm_session_key: None,
            account_session_ttl_seconds: 28_800,
            account_auth_attempts_per_minute: 20,
            custody: None,
            identity_cleanup: crate::lifecycle::CleanupConfig::default(),
        }
    }

    pub fn from_env() -> Result<Self, KernelError> {
        let environment = runtime_environment_from_env()?;
        reject_legacy_mode_flag("AUTH360_CONTROL_ENABLED")?;
        reject_legacy_mode_flag("AUTH360_UNIFIED_IDENTITY_ENABLED")?;
        let deployment_mode = parse_deployment_mode(&required_secret("AUTH360_DEPLOYMENT_MODE")?)?;
        let standalone_realm_slug = optional_secret("AUTH360_STANDALONE_REALM_SLUG")?;
        let bootstrap_credentials = bootstrap_credentials_from_env()?;
        let client_secret_key = optional_secret("AUTH360_CLIENT_SECRET_KEY")?
            .map(|value| SecretKey::decode("AUTH360_CLIENT_SECRET_KEY", &value))
            .transpose()?;
        let signing_backend = env::var("AUTH360_SIGNING_BACKEND").unwrap_or_else(|_| "none".into());
        let development_key_encryption_key = match signing_backend.as_str() {
            "none" | "aws_kms" => None,
            "local_dev" if environment.is_local() => {
                let value = required_secret("AUTH360_DEV_KEY_ENCRYPTION_KEY")?;
                Some(SecretKey::decode("AUTH360_DEV_KEY_ENCRYPTION_KEY", &value)?)
            }
            "local_dev" => {
                return Err(KernelError::configuration(
                    "local_dev signing backend is forbidden outside local",
                ));
            }
            _ => {
                return Err(KernelError::configuration(
                    "AUTH360_SIGNING_BACKEND must be none, local_dev or aws_kms",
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
        let public_protocol_origin = optional_secret("AUTH360_PUBLIC_PROTOCOL_ORIGIN")?
            .map(|value| {
                Url::parse(&value).map_err(|_| {
                    KernelError::configuration(
                        "AUTH360_PUBLIC_PROTOCOL_ORIGIN must be an absolute URL",
                    )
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
        if env::var_os("AUTH360_COMMUNICATION_MODE").is_some() {
            return Err(KernelError::configuration(
                "AUTH360_COMMUNICATION_MODE has been replaced by environment-selected delivery",
            ));
        }
        let communication_mode = communication_mode_for(environment);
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
            deployment_mode,
            standalone_realm_slug,
            bootstrap_credentials,
            client_secret_key,
            development_key_encryption_key,
            user_auth_argon2_concurrency,
            public_ui_origin,
            public_protocol_origin,
            signup_verification_ttl_seconds,
            invitation_ttl_seconds,
            signup_attempts_per_hour,
            communication_mode,
            account_credential_pepper,
            account_session_key,
            realm_credential_pepper,
            realm_session_key,
            account_session_ttl_seconds,
            account_auth_attempts_per_minute,
            custody: if signing_backend == "aws_kms" {
                Some(crate::custody_config::CustodyConfig::from_env()?)
            } else {
                None
            },
            identity_cleanup: crate::lifecycle::CleanupConfig::from_env()?,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), KernelError> {
        if self.development_key_encryption_key.is_some()
            && (!self.environment.is_local() || self.custody.is_some())
        {
            return Err(KernelError::configuration(
                "local signing cannot be combined with production custody or non-local environments",
            ));
        }
        if let Some(custody) = &self.custody {
            custody.validate()?;
        }
        let required = [
            (
                "AUTH360_CLIENT_SECRET_KEY",
                self.client_secret_key.is_some(),
            ),
            (
                "AUTH360_ACCOUNT_CREDENTIAL_PEPPER",
                self.account_credential_pepper.is_some(),
            ),
            (
                "AUTH360_ACCOUNT_SESSION_KEY",
                self.account_session_key.is_some(),
            ),
            (
                "AUTH360_REALM_CREDENTIAL_PEPPER",
                self.realm_credential_pepper.is_some(),
            ),
            (
                "AUTH360_REALM_SESSION_KEY",
                self.realm_session_key.is_some(),
            ),
            ("AUTH360_PUBLIC_UI_ORIGIN", self.public_ui_origin.is_some()),
            (
                "AUTH360_PUBLIC_PROTOCOL_ORIGIN",
                self.public_protocol_origin.is_some(),
            ),
            (
                "configured communication delivery",
                self.communication_mode != CommunicationMode::Disabled,
            ),
        ];
        let missing: Vec<_> = required
            .into_iter()
            .filter_map(|(name, present)| (!present).then_some(name))
            .collect();
        if !missing.is_empty() {
            return Err(KernelError::configuration(format!(
                "deployment mode is missing required configuration: {}",
                missing.join(", ")
            )));
        }

        let mut keys = vec![
            (
                "AUTH360_CLIENT_SECRET_KEY",
                self.client_secret_key.as_ref().expect("checked above"),
            ),
            (
                "AUTH360_ACCOUNT_CREDENTIAL_PEPPER",
                self.account_credential_pepper
                    .as_ref()
                    .expect("checked above"),
            ),
            (
                "AUTH360_ACCOUNT_SESSION_KEY",
                self.account_session_key.as_ref().expect("checked above"),
            ),
            (
                "AUTH360_REALM_CREDENTIAL_PEPPER",
                self.realm_credential_pepper
                    .as_ref()
                    .expect("checked above"),
            ),
            (
                "AUTH360_REALM_SESSION_KEY",
                self.realm_session_key.as_ref().expect("checked above"),
            ),
        ];
        if let Some(key) = &self.development_key_encryption_key {
            keys.push(("AUTH360_DEV_KEY_ENCRYPTION_KEY", key));
        }
        for (index, (left_name, left)) in keys.iter().enumerate() {
            for (right_name, right) in keys.iter().skip(index + 1) {
                if left.expose_to_crypto() == right.expose_to_crypto() {
                    return Err(KernelError::configuration(format!(
                        "{left_name} and {right_name} must use distinct values"
                    )));
                }
            }
        }
        match (self.deployment_mode, self.standalone_realm_slug.as_deref()) {
            (DeploymentMode::Standalone, Some(slug)) => validate_slug(slug)?,
            (DeploymentMode::Standalone, None) => {
                return Err(KernelError::configuration(
                    "standalone mode requires AUTH360_STANDALONE_REALM_SLUG",
                ));
            }
            (DeploymentMode::Managed, Some(_)) => {
                return Err(KernelError::configuration(
                    "AUTH360_STANDALONE_REALM_SLUG is only valid in standalone mode",
                ));
            }
            (DeploymentMode::Managed, None) => {}
        }
        if !self.environment.is_local() && self.communication_mode == CommunicationMode::Disabled {
            return Err(KernelError::configuration(
                "dev, qa, and prod require a non-local communication delivery adapter",
            ));
        }
        for (name, origin) in [
            (
                "public UI origin",
                self.public_ui_origin.as_ref().expect("checked above"),
            ),
            (
                "public protocol origin",
                self.public_protocol_origin.as_ref().expect("checked above"),
            ),
        ] {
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
                return Err(KernelError::configuration(format!(
                    "{name} must be trusted HTTPS (or loopback HTTP locally) without path credentials, query, or fragment"
                )));
            }
        }
        Ok(())
    }

    pub fn realm_issuer(&self, slug: &str) -> String {
        let mut issuer = self
            .public_protocol_origin
            .clone()
            .expect("validated product configuration has a public protocol origin");
        issuer.set_path(&format!("/realms/{slug}"));
        issuer.to_string().trim_end_matches('/').to_owned()
    }

    /// The absolute URL of the discovery route `discovery.rs`'s router actually registers it at:
    /// `/.well-known/oauth-authorization-server/realms/{slug}`, with the well-known segment
    /// first and the Realm slug appended last — the opposite nesting from [`Self::realm_issuer`],
    /// which already ends in `/realms/{slug}`. Built directly from the origin so the two paths
    /// can never diverge by string-concatenating one onto the other.
    pub fn realm_discovery_url(&self, slug: &str) -> String {
        let mut url = self
            .public_protocol_origin
            .clone()
            .expect("validated product configuration has a public protocol origin");
        url.set_path(&format!(
            "/.well-known/oauth-authorization-server/realms/{slug}"
        ));
        url.to_string()
    }

    #[cfg(test)]
    pub fn for_tests(_token: &str) -> Self {
        Self {
            environment: RuntimeEnvironment::Local,
            deployment_mode: DeploymentMode::Managed,
            standalone_realm_slug: None,
            bootstrap_credentials: None,
            client_secret_key: Some(SecretKey::for_tests(7)),
            development_key_encryption_key: Some(SecretKey::for_tests(11)),
            user_auth_argon2_concurrency: 4,
            public_ui_origin: Some(Url::parse("http://localhost:3000/").unwrap()),
            public_protocol_origin: Some(Url::parse("http://localhost:3001/").unwrap()),
            signup_verification_ttl_seconds: 1_800,
            invitation_ttl_seconds: 604_800,
            signup_attempts_per_hour: 10,
            communication_mode: CommunicationMode::DevelopmentLog,
            account_credential_pepper: Some(SecretKey::for_tests(29)),
            account_session_key: Some(SecretKey::for_tests(31)),
            realm_credential_pepper: Some(SecretKey::for_tests(37)),
            realm_session_key: Some(SecretKey::for_tests(41)),
            account_session_ttl_seconds: 28_800,
            account_auth_attempts_per_minute: 20,
            custody: None,
            identity_cleanup: crate::lifecycle::CleanupConfig::default(),
        }
    }
}

pub(crate) fn parse_u32(
    name: &str,
    default: u32,
    minimum: u32,
    maximum: u32,
) -> Result<u32, KernelError> {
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

fn parse_deployment_mode(value: &str) -> Result<DeploymentMode, KernelError> {
    match value {
        "standalone" => Ok(DeploymentMode::Standalone),
        "managed" => Ok(DeploymentMode::Managed),
        _ => Err(KernelError::configuration(
            "AUTH360_DEPLOYMENT_MODE must be standalone or managed",
        )),
    }
}

fn parse_runtime_environment(value: &str) -> Result<RuntimeEnvironment, KernelError> {
    match value {
        "local" => Ok(RuntimeEnvironment::Local),
        "dev" => Ok(RuntimeEnvironment::Dev),
        "qa" => Ok(RuntimeEnvironment::Qa),
        "prod" => Ok(RuntimeEnvironment::Prod),
        _ => Err(KernelError::configuration(
            "AUTH360_ENV must be local, dev, qa, or prod",
        )),
    }
}

/// `ENVIRONMENT` is the canonical deployment-stage selector. Keep the former
/// `AUTH360_ENV` spelling as a transition fallback so a local checkout does
/// not silently change posture during the configuration migration. Supplying
/// both with different values is rejected rather than guessing which security
/// posture an operator intended.
fn runtime_environment_from_env() -> Result<RuntimeEnvironment, KernelError> {
    let environment = env::var("ENVIRONMENT").ok();
    let legacy_environment = env::var("AUTH360_ENV").ok();
    match (environment, legacy_environment) {
        (Some(environment), Some(legacy)) if environment != legacy => Err(
            KernelError::configuration("ENVIRONMENT and AUTH360_ENV must agree when both are set"),
        ),
        (Some(environment), _) => parse_runtime_environment(&environment),
        (None, Some(legacy)) => parse_runtime_environment(&legacy),
        (None, None) => parse_runtime_environment("local"),
    }
}

fn communication_mode_for(environment: RuntimeEnvironment) -> CommunicationMode {
    if environment.is_local() {
        CommunicationMode::DevelopmentLog
    } else {
        CommunicationMode::Disabled
    }
}

fn reject_legacy_mode_flag(name: &str) -> Result<(), KernelError> {
    if env::var_os(name).is_some() {
        return Err(KernelError::configuration(format!(
            "{name} has been replaced by AUTH360_DEPLOYMENT_MODE"
        )));
    }
    Ok(())
}

fn bootstrap_credentials_from_env() -> Result<Option<BootstrapCredentials>, KernelError> {
    let identifier = direct_or_file("AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER")?;
    let password_verifier = direct_or_file("AUTH360_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER")?;
    bootstrap_credentials(identifier, password_verifier)
}

/// Resolves one secret source without ever including its value or its file path in an error.
fn direct_or_file(name: &str) -> Result<Option<String>, KernelError> {
    let direct = optional_secret(name)?;
    let file_name = format!("{name}_FILE");
    let file =
        match env::var(&file_name) {
            Ok(path) if path.is_empty() => {
                return Err(KernelError::configuration(format!(
                    "{file_name} must not be empty when set"
                )));
            }
            Ok(path) => Some(fs::read_to_string(path).map_err(|_| {
                KernelError::configuration(format!("{file_name} could not be read"))
            })?),
            Err(env::VarError::NotPresent) => None,
            Err(_) => {
                return Err(KernelError::configuration(format!(
                    "{file_name} is not valid Unicode"
                )));
            }
        };
    select_input(name, direct, file)
}

fn select_input(
    name: &str,
    direct: Option<String>,
    file: Option<String>,
) -> Result<Option<String>, KernelError> {
    match (direct, file) {
        (Some(_), Some(_)) => Err(KernelError::configuration(format!(
            "{name} and {name}_FILE are mutually exclusive"
        ))),
        (Some(value), None) | (None, Some(value)) if value.is_empty() => Err(
            KernelError::configuration(format!("{name} must not be empty when set")),
        ),
        (Some(value), None) | (None, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

fn bootstrap_credentials(
    identifier: Option<String>,
    password_verifier: Option<String>,
) -> Result<Option<BootstrapCredentials>, KernelError> {
    let (identifier, password_verifier) = match (identifier, password_verifier) {
        (Some(identifier), Some(password_verifier)) => (identifier, password_verifier),
        (None, None) => return Ok(None),
        _ => {
            return Err(KernelError::configuration(
                "bootstrap identifier and password verifier must be configured together",
            ));
        }
    };
    let hash = PasswordHash::new(&password_verifier).map_err(|_| {
        KernelError::configuration("bootstrap password verifier must be a valid Argon2id hash")
    })?;
    if hash.algorithm.as_str() != "argon2id" {
        return Err(KernelError::configuration(
            "bootstrap password verifier must be a valid Argon2id hash",
        ));
    }
    Ok(Some(BootstrapCredentials {
        identifier: Arc::from(identifier),
        password_verifier: Arc::from(password_verifier),
    }))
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
    #[test]
    fn custody_configuration_never_allows_a_local_fallback() {
        let mut config = super::SecurityConfig::for_tests("test");
        config.environment = super::RuntimeEnvironment::Prod;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("local signing")
        );
        config.environment = super::RuntimeEnvironment::Local;
        config.custody = Some(crate::custody_config::CustodyConfig {
            region: "us-east-1".into(),
            signing_keys: vec!["arn:aws:kms:us-east-1:123456789012:key/sign".into()],
            wrapping_keys: vec!["arn:aws:kms:us-east-1:123456789012:key/wrap".into()],
        });
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("local signing")
        );
        config.development_key_encryption_key = None;
        assert!(config.validate().is_ok());
    }

    use url::Url;

    use super::{CommunicationMode, DeploymentMode, RuntimeEnvironment, SecretKey, SecurityConfig};

    #[test]
    fn secret_keys_are_redacted() {
        assert!(!format!("{:?}", SecretKey::for_tests(9)).contains('9'));
    }

    #[test]
    fn test_configuration_selects_a_concrete_deployment_mode() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        assert_eq!(config.deployment_mode, DeploymentMode::Managed);
        config.deployment_mode = DeploymentMode::Standalone;
        config.standalone_realm_slug = Some("standalone".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn standalone_mode_requires_only_a_valid_standalone_realm_slug() {
        let mut config = SecurityConfig::for_tests("unused");
        config.deployment_mode = DeploymentMode::Standalone;
        assert!(config.validate().is_err());
        config.standalone_realm_slug = Some("Not-a-slug".into());
        assert!(config.validate().is_err());
        config.standalone_realm_slug = Some("standalone".into());
        assert!(config.validate().is_ok());
        config.deployment_mode = DeploymentMode::Managed;
        assert!(config.validate().is_err());
    }

    #[test]
    fn deployment_mode_parser_rejects_missing_and_legacy_values() {
        assert_eq!(
            super::parse_deployment_mode("standalone").unwrap(),
            DeploymentMode::Standalone
        );
        assert_eq!(
            super::parse_deployment_mode("managed").unwrap(),
            DeploymentMode::Managed
        );
        assert!(super::parse_deployment_mode("").is_err());
        assert!(super::parse_deployment_mode("true").is_err());
    }

    #[test]
    fn local_environment_is_the_only_console_link_sink() {
        assert_eq!(
            super::parse_runtime_environment("local").unwrap(),
            RuntimeEnvironment::Local
        );
        for environment in ["dev", "qa", "prod"] {
            let environment = super::parse_runtime_environment(environment).unwrap();
            assert_eq!(
                super::communication_mode_for(environment),
                CommunicationMode::Disabled
            );
        }
        assert_eq!(
            super::communication_mode_for(RuntimeEnvironment::Local),
            CommunicationMode::DevelopmentLog
        );
        assert!(super::parse_runtime_environment("development").is_err());
    }

    #[test]
    fn bootstrap_inputs_are_paired_validated_and_redacted() {
        let verifier = "$argon2id$v=19$m=19456,t=2,p=1$c29tZS1zYWx0$MDEyMzQ1Njc4OWFiY2RlZg";
        let bootstrap =
            super::bootstrap_credentials(Some("admin@example.test".into()), Some(verifier.into()))
                .unwrap()
                .unwrap();
        assert_eq!(bootstrap.identifier(), "admin@example.test");
        assert_eq!(bootstrap.password_verifier(), verifier);
        let debug = format!("{bootstrap:?}");
        assert!(!debug.contains("admin@example.test"));
        assert!(!debug.contains(verifier));
        assert!(super::bootstrap_credentials(Some("admin@example.test".into()), None).is_err());
        assert!(super::bootstrap_credentials(None, Some(verifier.into())).is_err());
        assert!(
            super::bootstrap_credentials(
                Some("admin@example.test".into()),
                Some("not-an-argon2-verifier".into()),
            )
            .is_err()
        );
    }

    #[test]
    fn bootstrap_direct_and_file_inputs_are_mutually_exclusive() {
        assert!(
            super::select_input("AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER", None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            super::select_input(
                "AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER",
                Some("admin@example.test".into()),
                Some("mounted-secret".into()),
            )
            .is_err()
        );
    }

    #[test]
    fn deployment_mode_requires_complete_distinct_security_configuration() {
        let mut config = SecurityConfig::for_tests("01234567890123456789012345678901");
        assert!(config.validate().is_ok());

        config.account_session_key = None;
        assert!(config.validate().is_err());
        config.account_session_key = Some(SecretKey::for_tests(31));
        config.account_credential_pepper = None;
        assert!(config.validate().is_err());

        config.account_credential_pepper = Some(SecretKey::for_tests(29));
        config.realm_credential_pepper = None;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("AUTH360_REALM_CREDENTIAL_PEPPER"));
        config.realm_credential_pepper = Some(SecretKey::for_tests(37));
        config.realm_session_key = None;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("AUTH360_REALM_SESSION_KEY"));
        config.realm_session_key = Some(SecretKey::for_tests(41));

        config.realm_session_key = config.account_session_key.clone();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("must use distinct values"));
        config.realm_session_key = Some(SecretKey::for_tests(41));

        config.development_key_encryption_key = config.client_secret_key.clone();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("AUTH360_DEV_KEY_ENCRYPTION_KEY"));
        config.development_key_encryption_key = Some(SecretKey::for_tests(11));

        config.public_ui_origin = Some(Url::parse("http://console.example/").unwrap());
        assert!(config.validate().is_err());

        config.public_ui_origin = Some(Url::parse("http://localhost:3000/").unwrap());
        config.environment = RuntimeEnvironment::Prod;
        assert!(config.validate().is_err());
        config.communication_mode = CommunicationMode::Disabled;
        assert!(config.validate().is_err());
    }

    #[test]
    fn protocol_origin_is_independent_from_the_console_and_builds_realm_issuers() {
        let mut config = SecurityConfig::for_tests("test");
        assert_eq!(
            config.realm_issuer("finsnap-dev"),
            "http://localhost:3001/realms/finsnap-dev"
        );

        config.public_protocol_origin = Some(Url::parse("http://localhost:3001/api").unwrap());
        assert!(config.validate().is_err());

        config.public_protocol_origin = Some(Url::parse("https://auth.example/").unwrap());
        config.public_ui_origin = Some(Url::parse("https://auth.example/").unwrap());
        assert!(
            config.validate().is_ok(),
            "a proxy may share one public origin"
        );
    }
}
