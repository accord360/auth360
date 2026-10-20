use crate::contracts::realm::{
    ClientAuthMethod, CreateOAuthClientRequest, DpopPolicy, OAuthApplicationType, OAuthClientType,
    RealmSecurityConfig,
};
use chrono::{DateTime, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use url::{Host, Url};
use uuid::Uuid;

use crate::error::KernelError;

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

pub fn validate_security_config(config: &RealmSecurityConfig) -> Result<(), KernelError> {
    if config.oidc_enabled {
        return Err(KernelError::validation(
            "OIDC cannot be enabled before the provider capability is implemented",
        ));
    }
    if !(60..=3600).contains(&config.access_token_ttl_seconds)
        || !(300..=31_536_000).contains(&config.refresh_token_ttl_seconds)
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
    validate_client_protocol(
        input.application_type,
        input.client_type,
        input.token_endpoint_auth_method,
        &input.grant_types,
        true,
    )?;
    Ok(name)
}

/// Expands application presets in the domain boundary so browser and direct API callers receive
/// exactly the same secure defaults.
pub fn client_preset(application_type: OAuthApplicationType) -> CreateOAuthClientRequest {
    let (client_type, method, grants) = match application_type {
        OAuthApplicationType::Native | OAuthApplicationType::SinglePageWeb => (
            OAuthClientType::Public,
            ClientAuthMethod::None,
            vec!["authorization_code".into(), "refresh_token".into()],
        ),
        OAuthApplicationType::RegularWeb => (
            OAuthClientType::Confidential,
            ClientAuthMethod::ClientSecretBasic,
            vec!["authorization_code".into(), "refresh_token".into()],
        ),
        OAuthApplicationType::MachineToMachine => (
            OAuthClientType::Confidential,
            ClientAuthMethod::ClientSecretBasic,
            vec!["client_credentials".into()],
        ),
    };
    CreateOAuthClientRequest {
        name: String::new(),
        application_type,
        client_type,
        token_endpoint_auth_method: method,
        grant_types: grants,
        require_dpop: false,
    }
}

/// OAuth 2.1 compatibility rules shared by creation and revision-safe edits.
pub fn validate_client_protocol(
    application_type: OAuthApplicationType,
    client_type: OAuthClientType,
    auth_method: ClientAuthMethod,
    grant_types: &[String],
    require_pkce: bool,
) -> Result<(), KernelError> {
    if grant_types.is_empty() {
        return Err(KernelError::validation(
            "at least one supported grant type is required",
        ));
    }
    for grant in grant_types {
        if !matches!(
            grant.as_str(),
            "authorization_code" | "refresh_token" | "client_credentials"
        ) {
            return Err(KernelError::validation(format!(
                "unsupported grant type: {grant}"
            )));
        }
    }
    {
        let mut seen = std::collections::HashSet::with_capacity(grant_types.len());
        if !grant_types.iter().all(|grant| seen.insert(grant.as_str())) {
            return Err(KernelError::validation(
                "grant types must not contain duplicates",
            ));
        }
    }
    let has_code = grant_types
        .iter()
        .any(|grant| grant == "authorization_code");
    let has_refresh = grant_types.iter().any(|grant| grant == "refresh_token");
    let has_machine = grant_types
        .iter()
        .any(|grant| grant == "client_credentials");
    if has_code && !require_pkce {
        return Err(KernelError::validation(
            "authorization_code requires S256 PKCE",
        ));
    }
    if has_refresh && !has_code {
        return Err(KernelError::validation(
            "refresh_token requires authorization_code",
        ));
    }
    if client_type == OAuthClientType::Public
        && (has_machine || auth_method != ClientAuthMethod::None)
    {
        return Err(KernelError::validation(
            "public clients must use none authentication and cannot use client_credentials",
        ));
    }
    if client_type == OAuthClientType::Confidential && auth_method == ClientAuthMethod::None {
        return Err(KernelError::validation(
            "confidential clients require client authentication",
        ));
    }
    if auth_method == ClientAuthMethod::PrivateKeyJwt {
        return Err(KernelError::validation(
            "private_key_jwt authentication is not yet supported by the token endpoint",
        ));
    }
    if application_type == OAuthApplicationType::MachineToMachine
        && (has_code || has_refresh || !has_machine)
    {
        return Err(KernelError::validation(
            "machine-to-machine clients only support client_credentials",
        ));
    }
    if application_type != OAuthApplicationType::MachineToMachine && has_machine {
        return Err(KernelError::validation(
            "interactive application types cannot use client_credentials",
        ));
    }
    Ok(())
}

/// A credentialed confidential Client cannot become public until its credentials are explicitly
/// revoked. Passing the storage-derived state in keeps the policy itself deterministic and
/// reusable at every Realm route binding.
pub fn validate_client_update(
    application_type: OAuthApplicationType,
    client_type: OAuthClientType,
    auth_method: ClientAuthMethod,
    grant_types: &[String],
    require_pkce: bool,
    has_active_credentials: bool,
) -> Result<(), KernelError> {
    validate_client_protocol(
        application_type,
        client_type,
        auth_method,
        grant_types,
        require_pkce,
    )?;
    if client_type == OAuthClientType::Public && has_active_credentials {
        return Err(KernelError::conflict(
            "revoke active credentials before making a client public",
        ));
    }
    Ok(())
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
    if url.fragment().is_some() || url.username() != "" {
        return Err(KernelError::validation(
            "audience must be an HTTPS URL without userinfo or fragment",
        ));
    }
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback(&url)) {
        return Err(KernelError::validation(
            "audience must use HTTPS except for exact loopback development URIs",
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
    use crate::contracts::realm::{
        ClientAuthMethod, CreateOAuthClientRequest, OAuthApplicationType, OAuthClientType,
        RealmSecurityConfig,
    };

    use super::{
        client_preset, normalize_email, validate_audience, validate_client,
        validate_client_protocol, validate_client_update, validate_redirect_uri,
        validate_security_config,
    };

    #[test]
    fn redirect_matching_values_are_not_normalized() {
        assert!(validate_redirect_uri("https://app.example/callback").is_ok());
        assert!(validate_redirect_uri("https://*.example/callback").is_err());
        assert!(validate_redirect_uri("https://app.example/callback#fragment").is_err());
    }

    #[test]
    fn audience_allows_https_and_exact_loopback_but_rejects_everything_else() {
        assert!(validate_audience("https://api.example/").is_ok());
        assert!(validate_audience("http://localhost:9000").is_ok());
        assert!(validate_audience("http://127.0.0.1:9000").is_ok());
        assert!(validate_audience("http://[::1]:9000").is_ok());
        assert!(validate_audience("http://api.example/").is_err());
        assert!(validate_audience("https://user@api.example/").is_err());
        assert!(validate_audience("https://api.example/#fragment").is_err());
        assert!(validate_audience("not a url").is_err());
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
            application_type: OAuthApplicationType::MachineToMachine,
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
    fn presets_expand_to_only_compatible_protocols() {
        for kind in [
            OAuthApplicationType::Native,
            OAuthApplicationType::SinglePageWeb,
            OAuthApplicationType::RegularWeb,
            OAuthApplicationType::MachineToMachine,
        ] {
            let mut preset = super::client_preset(kind);
            preset.name = "Example".into();
            assert!(validate_client(&preset).is_ok(), "{kind:?}");
        }
        let mut interactive = super::client_preset(OAuthApplicationType::Native);
        interactive.name = "Native".into();
        assert!(
            super::validate_client_protocol(
                interactive.application_type,
                interactive.client_type,
                interactive.token_endpoint_auth_method,
                &interactive.grant_types,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn security_policy_enforces_every_lifetime_bound_and_rotation() {
        let mut config = RealmSecurityConfig::default();
        assert!(validate_security_config(&config).is_ok());

        config.access_token_ttl_seconds = 59;
        assert!(validate_security_config(&config).is_err());
        config.access_token_ttl_seconds = 3_601;
        assert!(validate_security_config(&config).is_err());
        config.access_token_ttl_seconds = 600;

        config.refresh_token_ttl_seconds = 299;
        assert!(validate_security_config(&config).is_err());
        config.refresh_token_ttl_seconds = 31_536_001;
        assert!(validate_security_config(&config).is_err());
        config.refresh_token_ttl_seconds = 300;
        assert!(validate_security_config(&config).is_ok());

        config.agent_token_ttl_seconds = 29;
        assert!(validate_security_config(&config).is_err());
        config.agent_token_ttl_seconds = 300;
        config.authorization_code_ttl_seconds = 301;
        assert!(validate_security_config(&config).is_err());
        config.authorization_code_ttl_seconds = 60;
        config.refresh_token_rotation = false;
        assert!(validate_security_config(&config).is_err());
    }

    #[test]
    fn client_protocol_rejects_each_unsafe_transition() {
        let interactive = client_preset(OAuthApplicationType::SinglePageWeb);
        assert!(
            validate_client_protocol(
                interactive.application_type,
                interactive.client_type,
                interactive.token_endpoint_auth_method,
                &interactive.grant_types,
                false,
            )
            .is_err()
        );
        assert!(
            validate_client_protocol(
                OAuthApplicationType::SinglePageWeb,
                OAuthClientType::Public,
                ClientAuthMethod::ClientSecretBasic,
                &["authorization_code".into()],
                true,
            )
            .is_err()
        );
        assert!(
            validate_client_protocol(
                OAuthApplicationType::RegularWeb,
                OAuthClientType::Confidential,
                ClientAuthMethod::None,
                &["authorization_code".into()],
                true,
            )
            .is_err()
        );
        assert!(
            validate_client_protocol(
                OAuthApplicationType::MachineToMachine,
                OAuthClientType::Confidential,
                ClientAuthMethod::ClientSecretBasic,
                &["authorization_code".into(), "client_credentials".into()],
                true,
            )
            .is_err()
        );
        assert!(
            validate_client_protocol(
                OAuthApplicationType::Native,
                OAuthClientType::Public,
                ClientAuthMethod::None,
                &["refresh_token".into()],
                true,
            )
            .is_err()
        );
        assert!(
            validate_client_protocol(
                OAuthApplicationType::Native,
                OAuthClientType::Public,
                ClientAuthMethod::None,
                &[
                    "authorization_code".into(),
                    "refresh_token".into(),
                    "authorization_code".into(),
                ],
                true,
            )
            .is_err()
        );
        assert!(
            validate_client_protocol(
                OAuthApplicationType::RegularWeb,
                OAuthClientType::Confidential,
                ClientAuthMethod::PrivateKeyJwt,
                &["authorization_code".into(), "refresh_token".into()],
                true,
            )
            .is_err()
        );
        assert!(
            validate_client_update(
                OAuthApplicationType::Native,
                OAuthClientType::Public,
                ClientAuthMethod::None,
                &["authorization_code".into()],
                true,
                true,
            )
            .is_err()
        );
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
