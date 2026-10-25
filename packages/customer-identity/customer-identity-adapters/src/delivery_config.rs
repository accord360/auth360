//! Explicit delivery configuration; no SMTP, capture or key fallback.
use crate::{
    auth_config::AuthenticationConfig,
    bootstrap::setting,
    config::ConfigError,
    mail::{SmtpMailTransport, SmtpSecurity, SmtpSettings},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

/// Dedicated challenge/outbox keys and an explicit SMTP transport, with no Debug implementation.
pub struct DeliveryConfig {
    /// Dedicated challenge MAC key; never interchangeable with sessions or encryption.
    pub challenge_key: [u8; 32],
    /// Dedicated authenticated-encryption key for transient delivery payloads.
    pub encryption_key: [u8; 32],
    /// Explicit mail relay and hosted-UI destination.
    pub smtp: SmtpSettings,
}
impl DeliveryConfig {
    /// Missing delivery mode leaves onboarding unconfigured; partial input fails closed.
    pub fn parse(
        get: &impl Fn(&str) -> Option<String>,
        authentication: Option<&AuthenticationConfig>,
    ) -> Result<Option<Self>, ConfigError> {
        let mode = get("CUSTOMER_MAIL_TRANSPORT");
        let challenge = setting(get, "CUSTOMER_CHALLENGE_KEY")?;
        let encryption = setting(get, "CUSTOMER_DELIVERY_ENCRYPTION_KEY")?;
        if mode.is_none() && challenge.is_none() && encryption.is_none() {
            if [
                "CUSTOMER_SMTP_HOST",
                "CUSTOMER_SMTP_PORT",
                "CUSTOMER_SMTP_SECURITY",
                "CUSTOMER_SMTP_FROM",
                "CUSTOMER_SMTP_USERNAME",
                "CUSTOMER_SMTP_USERNAME_FILE",
                "CUSTOMER_SMTP_PASSWORD",
                "CUSTOMER_SMTP_PASSWORD_FILE",
            ]
            .iter()
            .any(|key| get(key).is_some())
            {
                return Err(ConfigError("CUSTOMER_MAIL_TRANSPORT"));
            }
            return Ok(None);
        }
        if mode.as_deref() != Some("smtp") {
            return Err(ConfigError("CUSTOMER_MAIL_TRANSPORT"));
        }
        let authentication = authentication.ok_or(ConfigError(
            "CUSTOMER_ADMIN_SESSION_KEY/CUSTOMER_USER_SESSION_KEY",
        ))?;
        let decode = |input: Option<String>, name| -> Result<[u8; 32], ConfigError> {
            URL_SAFE_NO_PAD
                .decode(input.ok_or(ConfigError(name))?)
                .map_err(|_| ConfigError(name))?
                .try_into()
                .map_err(|_| ConfigError(name))
        };
        let challenge_key = decode(challenge, "CUSTOMER_CHALLENGE_KEY")?;
        let encryption_key = decode(encryption, "CUSTOMER_DELIVERY_ENCRYPTION_KEY")?;
        let keys = [
            authentication.admin_key,
            authentication.user_key,
            challenge_key,
            encryption_key,
        ];
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                return Err(ConfigError(
                    "CUSTOMER_CHALLENGE_KEY/CUSTOMER_DELIVERY_ENCRYPTION_KEY",
                ));
            }
        }
        let host = get("CUSTOMER_SMTP_HOST")
            .filter(|v| !v.is_empty() && v.len() <= 253)
            .ok_or(ConfigError("CUSTOMER_SMTP_HOST"))?;
        let security =
            get("CUSTOMER_SMTP_SECURITY").ok_or(ConfigError("CUSTOMER_SMTP_SECURITY"))?;
        let default = if security == "tls" { 465 } else { 587 };
        let port = get("CUSTOMER_SMTP_PORT")
            .map(|v| {
                v.parse::<u16>()
                    .map_err(|_| ConfigError("CUSTOMER_SMTP_PORT"))
            })
            .transpose()?
            .unwrap_or(default);
        let security = match security.as_str() {
            "tls" => SmtpSecurity::Tls,
            "starttls" => SmtpSecurity::StartTls,
            "local_fixture" if get("CUSTOMER_ENVIRONMENT").as_deref() == Some("local") => {
                let ip = host
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| ConfigError("CUSTOMER_SMTP_HOST"))?;
                if !ip.is_loopback() {
                    return Err(ConfigError("CUSTOMER_SMTP_HOST"));
                }
                SmtpSecurity::LocalFixture(std::net::SocketAddr::new(ip, port))
            }
            _ => return Err(ConfigError("CUSTOMER_SMTP_SECURITY")),
        };
        let username = setting(get, "CUSTOMER_SMTP_USERNAME")?;
        let password = setting(get, "CUSTOMER_SMTP_PASSWORD")?;
        let credentials = match (username, password) {
            (None, None) => None,
            (Some(u), Some(p)) => Some((u, p)),
            _ => return Err(ConfigError("CUSTOMER_SMTP_USERNAME/CUSTOMER_SMTP_PASSWORD")),
        };
        let smtp = SmtpSettings {
            host,
            port,
            security,
            credentials,
            from: get("CUSTOMER_SMTP_FROM").ok_or(ConfigError("CUSTOMER_SMTP_FROM"))?,
            ui_origin: format!(
                "{}{}",
                get("CUSTOMER_AUTH_UI_ORIGIN")
                    .ok_or(ConfigError("CUSTOMER_AUTH_UI_ORIGIN"))?
                    .trim_end_matches('/'),
                get("CUSTOMER_AUTH_UI_BASE_PATH").unwrap_or_default()
            ),
        };
        SmtpMailTransport::new(smtp.clone())
            .map_err(|_| ConfigError("CUSTOMER_SMTP/CUSTOMER_AUTH_UI_ORIGIN"))?;
        Ok(Some(Self {
            challenge_key,
            encryption_key,
            smtp,
        }))
    }
}
