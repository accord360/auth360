//! Explicit identity-plane keys and trusted public-origin configuration.
use crate::{bootstrap::setting, config::ConfigError};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::net::IpAddr;

/// Independent deployment secrets; intentionally neither Debug nor Serialize.
pub struct AuthenticationConfig {
    /// Administrator opaque-session protection key.
    pub admin_key: [u8; 32],
    /// Directory-user opaque-session protection key.
    pub user_key: [u8; 32],
    /// Canonical issuer origin, persisted once and checked on every startup.
    pub public_origin: String,
    /// Explicit socket peers permitted to provide X-Forwarded-For chains.
    pub trusted_proxies: Vec<IpAddr>,
}
/// Parses all-or-none authentication config and never derives missing keys.
impl AuthenticationConfig {
    /// Missing both keys leaves authentication unavailable; partial config fails closed.
    pub fn parse(get: &impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let admin = setting(get, "CUSTOMER_ADMIN_SESSION_KEY")?;
        let user = setting(get, "CUSTOMER_USER_SESSION_KEY")?;
        let (admin, user) = match (admin, user) {
            (None, None) => return Ok(None),
            (Some(a), Some(u)) => (a, u),
            _ => {
                return Err(ConfigError(
                    "CUSTOMER_ADMIN_SESSION_KEY/CUSTOMER_USER_SESSION_KEY",
                ));
            }
        };
        let decode = |value: String, key| -> Result<[u8; 32], ConfigError> {
            URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| ConfigError(key))?
                .try_into()
                .map_err(|_| ConfigError(key))
        };
        let admin_key = decode(admin, "CUSTOMER_ADMIN_SESSION_KEY")?;
        let user_key = decode(user, "CUSTOMER_USER_SESSION_KEY")?;
        if admin_key == user_key {
            return Err(ConfigError(
                "CUSTOMER_ADMIN_SESSION_KEY/CUSTOMER_USER_SESSION_KEY",
            ));
        }
        let origin = get("CUSTOMER_PUBLIC_ORIGIN").ok_or(ConfigError("CUSTOMER_PUBLIC_ORIGIN"))?;
        let url = url::Url::parse(&origin).map_err(|_| ConfigError("CUSTOMER_PUBLIC_ORIGIN"))?;
        let local = get("CUSTOMER_ENVIRONMENT").as_deref() == Some("local");
        let loopback = url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
            || !(url.scheme() == "https" || (local && loopback && url.scheme() == "http"))
        {
            return Err(ConfigError("CUSTOMER_PUBLIC_ORIGIN"));
        }
        let public_origin = url.origin().ascii_serialization();
        let proxies = get("CUSTOMER_TRUSTED_PROXIES").unwrap_or_default();
        let trusted_proxies = if proxies.is_empty() {
            vec![]
        } else {
            proxies
                .split(',')
                .map(|value| {
                    value
                        .trim()
                        .parse()
                        .map_err(|_| ConfigError("CUSTOMER_TRUSTED_PROXIES"))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        if trusted_proxies.len() > 16 {
            return Err(ConfigError("CUSTOMER_TRUSTED_PROXIES"));
        }
        Ok(Some(Self {
            admin_key,
            user_key,
            public_origin,
            trusted_proxies,
        }))
    }
}
