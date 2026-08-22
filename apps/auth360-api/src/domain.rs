use chrono::{DateTime, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use shared::{
    ClientAuthMethod, CreateOAuthClientRequest, DpopPolicy, OAuthClientType, RealmSecurityConfig,
};
use url::{Host, Url};
use uuid::Uuid;

use crate::{config::RuntimeEnvironment, error::KernelError};

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

pub trait RandomSource: Send + Sync {
    fn fill(&self, destination: &mut [u8]) -> Result<(), KernelError>;
}

pub struct RingRandomSource;

impl RandomSource for RingRandomSource {
    fn fill(&self, destination: &mut [u8]) -> Result<(), KernelError> {
        SystemRandom::new()
            .fill(destination)
            .map_err(|_| KernelError::Internal)
    }
}

pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::now_v7().simple())
}

pub fn validate_slug(slug: &str) -> Result<(), KernelError> {
    let valid = !slug.is_empty()
        && slug.len() <= 63
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && !slug.contains("--");
    if valid {
        Ok(())
    } else {
        Err(KernelError::validation(
            "slug must be lowercase kebab-case and at most 63 characters",
        ))
    }
}

pub fn validate_name(name: &str) -> Result<String, KernelError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return Err(KernelError::validation(
            "name must contain between 1 and 200 characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn normalize_email(value: &str) -> Result<(String, String), KernelError> {
    let display = value.trim();
    if !(3..=320).contains(&display.len()) || !display.is_ascii() {
        return Err(KernelError::field_validation(
            "email",
            "email must be a 3-320 byte ASCII address",
        ));
    }
    let mut parts = display.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 255
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'.' | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                )
        })
        || !domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(KernelError::field_validation(
            "email",
            "email has an unsupported ASCII address form",
        ));
    }
    Ok((display.to_owned(), display.to_ascii_lowercase()))
}

pub fn validate_issuer(issuer: &str, environment: RuntimeEnvironment) -> Result<Url, KernelError> {
    let url = Url::parse(issuer)
        .map_err(|_| KernelError::validation("issuer must be an absolute URL"))?;
    if url.query().is_some() || url.fragment().is_some() || url.username() != "" {
        return Err(KernelError::validation(
            "issuer must not include userinfo, query, or fragment",
        ));
    }
    let allowed = url.scheme() == "https"
        || (environment.is_local() && url.scheme() == "http" && is_loopback(&url));
    if !allowed {
        return Err(KernelError::validation(
            "issuer must use HTTPS except for loopback development issuers",
        ));
    }
    Ok(url)
}

pub fn validate_security_config(config: &RealmSecurityConfig) -> Result<(), KernelError> {
    if config.oidc_enabled {
        return Err(KernelError::validation(
            "OIDC cannot be enabled before the provider capability is implemented",
        ));
    }
    if !(60..=3600).contains(&config.access_token_ttl_seconds)
        || !(30..=600).contains(&config.agent_token_ttl_seconds)
        || !(30..=300).contains(&config.authorization_code_ttl_seconds)
        || !config.refresh_token_rotation
    {
        return Err(KernelError::validation(
            "realm security lifetimes or refresh rotation are outside safe bounds",
        ));
    }
    match config.dpop_policy {
        DpopPolicy::Optional | DpopPolicy::RequiredForAgents | DpopPolicy::Required => Ok(()),
    }
}

// Client, redirect-URI, audience, scope, and expiry validation for Client/resource-server/scope
// creation. That surface has no route yet in the new plane - it was removed with `control.rs` at
// cutover (12.7) and is a documented gap for a future change - so these are unreachable from
// production today. Kept, not deleted, because the validation logic itself is reusable and two of
// them already carry their own tests below.
#[allow(dead_code)]
pub fn validate_client(input: &CreateOAuthClientRequest) -> Result<String, KernelError> {
    let name = validate_name(&input.name)?;
    match (input.client_type, input.token_endpoint_auth_method) {
        (OAuthClientType::Public, ClientAuthMethod::None) => {}
        (OAuthClientType::Confidential, ClientAuthMethod::ClientSecretBasic)
        | (OAuthClientType::Confidential, ClientAuthMethod::PrivateKeyJwt) => {}
        _ => {
            return Err(KernelError::validation(
                "client type and token endpoint authentication method are inconsistent",
            ));
        }
    }
    if input.grant_types.is_empty() {
        return Err(KernelError::validation(
            "at least one supported grant type is required",
        ));
    }
    for grant in &input.grant_types {
        if !matches!(
            grant.as_str(),
            "authorization_code" | "refresh_token" | "client_credentials"
        ) {
            return Err(KernelError::validation(format!(
                "unsupported grant type: {grant}"
            )));
        }
        if input.client_type == OAuthClientType::Public && grant == "client_credentials" {
            return Err(KernelError::validation(
                "public clients cannot use client_credentials",
            ));
        }
    }
    Ok(name)
}

#[allow(dead_code)]
pub fn validate_redirect_uri(value: &str) -> Result<Url, KernelError> {
    if value.contains('*') {
        return Err(KernelError::validation(
            "redirect URI wildcard matching is not supported",
        ));
    }
    let url = Url::parse(value)
        .map_err(|_| KernelError::validation("redirect URI must be an absolute URL"))?;
    if url.fragment().is_some() || url.username() != "" {
        return Err(KernelError::validation(
            "redirect URI must not contain userinfo or a fragment",
        ));
    }
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback(&url)) {
        return Err(KernelError::validation(
            "redirect URI must use HTTPS except for exact loopback development URIs",
        ));
    }
    Ok(url)
}

#[allow(dead_code)]
pub fn validate_audience(value: &str) -> Result<(), KernelError> {
    let url = Url::parse(value)
        .map_err(|_| KernelError::validation("audience must be an absolute URL"))?;
    if url.scheme() != "https" || url.fragment().is_some() || url.username() != "" {
        return Err(KernelError::validation(
            "audience must be an HTTPS URL without userinfo or fragment",
        ));
    }
    Ok(())
}

#[allow(dead_code)]
pub fn validate_scope_name(value: &str) -> Result<(), KernelError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric() || (index > 0 && matches!(byte, b'.' | b'_' | b':' | b'-'))
        });
    if valid {
        Ok(())
    } else {
        Err(KernelError::validation(
            "scope name contains unsupported characters",
        ))
    }
}

#[allow(dead_code)]
pub fn parse_optional_future_time(
    value: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, KernelError> {
    value
        .map(|value| {
            let parsed = DateTime::parse_from_rfc3339(value)
                .map_err(|_| KernelError::validation("expires_at must be RFC 3339"))?
                .with_timezone(&Utc);
            if parsed <= now {
                return Err(KernelError::validation("expires_at must be in the future"));
            }
            Ok(parsed)
        })
        .transpose()
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use shared::{
        ClientAuthMethod, CreateOAuthClientRequest, OAuthClientType, RealmSecurityConfig,
    };

    use super::{
        RuntimeEnvironment, normalize_email, validate_client, validate_issuer,
        validate_redirect_uri, validate_security_config,
    };

    #[test]
    fn issuer_requires_https_except_for_local_loopback() {
        assert!(
            validate_issuer(
                "https://auth.example/realms/a",
                RuntimeEnvironment::Production
            )
            .is_ok()
        );
        assert!(
            validate_issuer(
                "http://localhost:3001/realms/a",
                RuntimeEnvironment::Development
            )
            .is_ok()
        );
        assert!(
            validate_issuer(
                "http://auth.example/realms/a",
                RuntimeEnvironment::Development
            )
            .is_err()
        );
    }

    #[test]
    fn redirect_matching_values_are_not_normalized() {
        assert!(validate_redirect_uri("https://app.example/callback").is_ok());
        assert!(validate_redirect_uri("https://*.example/callback").is_err());
        assert!(validate_redirect_uri("https://app.example/callback#fragment").is_err());
    }

    #[test]
    fn oidc_is_gated() {
        let config = RealmSecurityConfig {
            oidc_enabled: true,
            ..RealmSecurityConfig::default()
        };
        assert!(validate_security_config(&config).is_err());
    }

    #[test]
    fn client_type_and_grant_combinations_are_allowlisted() {
        let valid = CreateOAuthClientRequest {
            name: "Backend".into(),
            client_type: OAuthClientType::Confidential,
            token_endpoint_auth_method: ClientAuthMethod::ClientSecretBasic,
            grant_types: vec!["client_credentials".into()],
            require_dpop: false,
        };
        assert!(validate_client(&valid).is_ok());

        let invalid_public = CreateOAuthClientRequest {
            client_type: OAuthClientType::Public,
            ..valid.clone()
        };
        assert!(validate_client(&invalid_public).is_err());

        let unsupported = CreateOAuthClientRequest {
            grant_types: vec!["password".into()],
            ..valid
        };
        assert!(validate_client(&unsupported).is_err());
    }

    #[test]
    fn emails_are_deterministic_and_conservative() {
        assert_eq!(
            normalize_email(" Person.Name+tag@Example.COM ").unwrap(),
            (
                "Person.Name+tag@Example.COM".into(),
                "person.name+tag@example.com".into()
            )
        );
        assert_ne!(
            normalize_email("person.name@example.com").unwrap().1,
            normalize_email("personname@example.com").unwrap().1
        );
        assert!(normalize_email("two@@example.com").is_err());
        assert!(normalize_email("ü@example.com").is_err());
        assert!(normalize_email("a..b@example.com").is_err());
        assert!(normalize_email(&format!("{}@example.com", "a".repeat(65))).is_err());
    }
}
