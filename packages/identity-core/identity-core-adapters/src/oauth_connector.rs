//! Administrator-configured OAuth transport with fixed, public HTTPS destinations.
use crate::google_calendar::GoogleCalendar;
use identity_core_application::{ports::error::DependencyError as Error, vault::*};
use identity_core_domain::connection::RefreshOutcome;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

/// Non-secret service configuration, immutable once customers connect.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfiguration {
    /// Authorization endpoint opened in the customer's browser.
    pub authorization_url: String,
    /// Fixed server-side token exchange endpoint.
    pub token_url: String,
    /// Bearer-protected endpoint providing stable account identity.
    pub identity_url: String,
    /// JSON pointer to the immutable account identifier.
    pub subject_pointer: String,
    /// Optional upstream token revocation endpoint.
    pub revocation_url: Option<String>,
    /// Explicit provider scopes requested and required for connection.
    pub scopes: Vec<String>,
    /// Legacy read endpoint retained only to decode existing registrations during migration.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub read_url: String,
    /// Legacy projections; new authorization-only configurations do not require them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_fields: Vec<String>,
    /// Token endpoint authentication, either client_secret_post or client_secret_basic.
    pub authentication: String,
}
impl OAuthConfiguration {
    /// Rejects malformed configurations before storage or network activity.
    pub fn validate(&self) -> Result<(), Error> {
        identity_core_domain::provider_scope::ProviderScopes::new(self.scopes.clone())
            .map_err(|_| Error::InvalidData)?;
        if self.subject_pointer.split('/').any(|part| {
            matches!(
                part.to_ascii_lowercase().as_str(),
                "email" | "email_address" | "emailaddress"
            )
        }) {
            return Err(Error::InvalidData);
        }
        for url in [&self.authorization_url, &self.token_url, &self.identity_url] {
            endpoint(url)?;
        }
        if let Some(url) = &self.revocation_url {
            endpoint(url)?;
        }
        if !matches!(
            self.authentication.as_str(),
            "client_secret_post" | "client_secret_basic"
        ) || self.scopes.is_empty()
            || self.scopes.len() > 20
            || self.scopes.iter().any(|s| {
                s.is_empty()
                    || s.len() > 256
                    || s.chars().any(char::is_whitespace)
                    || s.chars().any(char::is_control)
            })
            || self.response_fields.iter().any(|s| {
                s.split('/').any(|p| {
                    matches!(
                        p.to_ascii_lowercase().as_str(),
                        "access_token"
                            | "refresh_token"
                            | "id_token"
                            | "client_secret"
                            | "password"
                            | "secret"
                            | "authorization"
                    )
                })
            })
            || self.response_fields.len() > 32
            || std::iter::once(&self.subject_pointer)
                .chain(self.response_fields.iter())
                .any(|s| !s.starts_with('/') || s.len() > 256 || s.chars().any(char::is_control))
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
    /// Google authorization preset, independent of Gmail or Calendar API operations.
    pub fn google(scopes: Vec<String>) -> Result<Self, Error> {
        let scopes = identity_core_domain::provider_scope::ProviderScopes::new(scopes)
            .map_err(|_| Error::InvalidData)?
            .values();
        if !scopes.iter().any(|scope| scope == "openid") {
            return Err(Error::InvalidData);
        }
        Ok(Self {
            authorization_url: "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent&include_granted_scopes=false".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            identity_url: "https://openidconnect.googleapis.com/v1/userinfo".into(),
            subject_pointer: "/sub".into(),
            revocation_url: Some("https://oauth2.googleapis.com/revoke".into()),
            scopes,
            read_url: String::new(),
            response_fields: Vec::new(),
            authentication: "client_secret_post".into(),
        })
    }
    /// Uses a specific Salesforce My Domain for identity and authorization.
    pub fn salesforce(origin: &str) -> Result<Self, Error> {
        let url = endpoint(origin)?;
        let host = url.host_str().ok_or(Error::InvalidData)?;
        if !host.ends_with(".my.salesforce.com") || url.path() != "/" || url.query().is_some() {
            return Err(Error::InvalidData);
        }
        let origin = url.origin().ascii_serialization();
        Ok(Self {
            authorization_url: format!("{origin}/services/oauth2/authorize"),
            token_url: format!("{origin}/services/oauth2/token"),
            identity_url: format!("{origin}/services/oauth2/userinfo"),
            subject_pointer: "/sub".into(),
            revocation_url: Some(format!("{origin}/services/oauth2/revoke")),
            scopes: vec!["openid".into(), "profile".into(), "refresh_token".into()],
            read_url: String::new(),
            response_fields: Vec::new(),
            authentication: "client_secret_post".into(),
        })
    }
    /// Creates a PKCE authorization request from trusted transaction values.
    pub fn authorization(
        &self,
        client: &str,
        callback: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> Result<String, Error> {
        self.validate()?;
        let mut url = endpoint(&self.authorization_url)?;
        if url.query_pairs().any(|(key, _)| {
            matches!(
                key.as_ref(),
                "client_id"
                    | "redirect_uri"
                    | "response_type"
                    | "scope"
                    | "state"
                    | "nonce"
                    | "code_challenge"
                    | "code_challenge_method"
            )
        }) {
            return Err(Error::InvalidData);
        }
        url.query_pairs_mut().extend_pairs([
            ("client_id", client),
            ("redirect_uri", callback),
            ("response_type", "code"),
            ("scope", &self.scopes.join(" ")),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ]);
        Ok(url.into())
    }
}
fn endpoint(raw: &str) -> Result<reqwest::Url, Error> {
    let u = reqwest::Url::parse(raw).map_err(|_| Error::InvalidData)?;
    if raw.len() > 2048
        || u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.port_or_known_default() != Some(443)
        || u.host_str().is_none()
    {
        return Err(Error::InvalidData);
    }
    if let Some(host) = u.host_str() {
        if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
            return Err(Error::InvalidData);
        }
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
            && !public_ip(ip)
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(u)
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 192 && o[1] == 0))
        }
        IpAddr::V6(v) => v
            .to_ipv4_mapped()
            .map(|v| public_ip(IpAddr::V4(v)))
            .unwrap_or_else(|| {
                let s = v.segments();
                (s[0] & 0xe000) == 0x2000
                    && !(s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] < 0x200))
                    && s[0] != 0x2002
            }),
    }
}
async fn client(raw: &str) -> Result<reqwest::Client, Error> {
    let url = endpoint(raw)?;
    let host = url.host_str().ok_or(Error::InvalidData)?;
    let addresses: Vec<SocketAddr> =
        tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 443)))
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(|_| Error::Unavailable)?
            .collect();
    if addresses.is_empty() || addresses.iter().any(|a| !public_ip(a.ip())) {
        return Err(Error::InvalidData);
    }
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .resolve_to_addrs(host, &addresses)
        .build()
        .map_err(|_| Error::Unavailable)
}
async fn body(mut r: reqwest::Response) -> Result<Vec<u8>, Error> {
    if !r.status().is_success() || r.content_length().is_some_and(|n| n > 65536) {
        return Err(Error::InvalidData);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| Error::Unavailable)? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(Error::InvalidData);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
/// Reusable provider implementation selected by trusted host configuration.
pub enum OAuthConnector {
    /// Built-in Calendar transport.
    Google(GoogleCalendar),
    /// Configured OAuth service.
    Custom(Box<OAuthConfiguration>),
}
impl OAuthConnector {
    /// Instantiates and validates a non-secret persisted provider definition.
    pub fn new(config: Option<OAuthConfiguration>) -> Result<Self, Error> {
        match config {
            Some(c) => {
                c.validate()?;
                Ok(Self::Custom(Box::new(c)))
            }
            None => Ok(Self::Google(GoogleCalendar::new()?)),
        }
    }
}
#[cfg(test)]
fn project(value: &serde_json::Value, fields: &[String]) -> Result<Vec<(String, String)>, Error> {
    fields
        .iter()
        .map(|p| {
            let v = value.pointer(p).ok_or(Error::InvalidData)?;
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Null => String::new(),
                _ => return Err(Error::InvalidData),
            };
            if s.len() > 4096 {
                return Err(Error::InvalidData);
            }
            Ok((p.clone(), s))
        })
        .collect()
}
#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    expires_in: Option<u32>,
    scope: Option<String>,
}
impl Tokens {
    fn credentials(self) -> Result<RefreshedCredentials, Error> {
        // Unknown provider expiry cannot be advertised as a usable backend token lifetime.
        let expiry = self.expires_in.ok_or(Error::InvalidData)?;
        if !self.token_type.eq_ignore_ascii_case("bearer") || !(1..=86400).contains(&expiry) {
            return Err(Error::InvalidData);
        }
        let scopes = self
            .scope
            .map(|s| {
                identity_core_domain::provider_scope::ProviderScopes::new(
                    s.split_ascii_whitespace().map(str::to_owned).collect(),
                )
                .map(|s| s.values())
                .map_err(|_| Error::InvalidData)
            })
            .transpose()?;
        Ok(RefreshedCredentials {
            scopes,
            access_token: ProviderSecret::new(self.access_token)?,
            refresh_token: self.refresh_token.map(ProviderSecret::new).transpose()?,
            expires_in: expiry,
        })
    }
}
async fn token_request(
    c: &OAuthConfiguration,
    id: &str,
    secret: &ProviderSecret,
    mut form: Vec<(&str, &str)>,
) -> Result<reqwest::Response, Error> {
    let http = client(&c.token_url).await?;
    let mut request = http.post(&c.token_url);
    if c.authentication == "client_secret_basic" {
        let encode = |value: &str| {
            url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>()
        };
        request = request.basic_auth(encode(id), Some(encode(secret.expose())));
    } else {
        form.extend([("client_id", id), ("client_secret", secret.expose())]);
    }
    request
        .form(&form)
        .send()
        .await
        .map_err(|_| Error::Unavailable)
}
impl ConnectionProvider for OAuthConnector {
    async fn connect(&self, r: ConnectExchange) -> Result<ConnectedCredentials, Error> {
        let Self::Custom(c) = self else {
            if let Self::Google(g) = self {
                return g.connect(r).await;
            }
            unreachable!()
        };
        let response = token_request(
            c,
            &r.client_id,
            &r.client_secret,
            vec![
                ("grant_type", "authorization_code"),
                ("code", r.code.expose()),
                ("redirect_uri", &r.callback),
                ("code_verifier", r.verifier.expose()),
            ],
        )
        .await?;
        let tokens: Tokens =
            serde_json::from_slice(&body(response).await?).map_err(|_| Error::InvalidData)?;
        let scopes: Vec<String> = tokens
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_else(|| c.scopes.clone());
        if identity_core_domain::provider_scope::ProviderScopes::new(scopes.clone()).is_err() {
            return Err(Error::InvalidData);
        }
        let credentials = tokens.credentials()?;
        if credentials.refresh_token.is_none() {
            return Err(Error::InvalidData);
        }
        let response = client(&c.identity_url)
            .await?
            .get(&c.identity_url)
            .bearer_auth(credentials.access_token.expose())
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        let identity: serde_json::Value =
            serde_json::from_slice(&body(response).await?).map_err(|_| Error::InvalidData)?;
        let subject = identity
            .pointer(&c.subject_pointer)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control))
            .ok_or(Error::InvalidData)?
            .to_owned();
        Ok(ConnectedCredentials {
            subject,
            scopes,
            credentials,
        })
    }
    async fn revoke(&self, token: &ProviderSecret) -> Result<(), Error> {
        match self {
            Self::Google(g) => g.revoke(token).await,
            Self::Custom(c) => {
                let url = c.revocation_url.as_ref().ok_or(Error::InvalidData)?;
                body(
                    client(url)
                        .await?
                        .post(url)
                        .form(&[("token", token.expose())])
                        .send()
                        .await
                        .map_err(|_| Error::Unavailable)?,
                )
                .await?;
                Ok(())
            }
        }
    }
}
impl OAuthConnectionProvider for OAuthConnector {
    async fn refresh(&self, r: RefreshRequest) -> RefreshResult {
        let Self::Custom(c) = self else {
            if let Self::Google(g) = self {
                return g.refresh(r).await;
            }
            unreachable!()
        };
        let result = async {
            let response = token_request(
                c,
                &r.client_id,
                &r.client_secret,
                vec![
                    ("grant_type", "refresh_token"),
                    ("refresh_token", r.refresh_token.expose()),
                ],
            )
            .await?;
            let tokens: Tokens =
                serde_json::from_slice(&body(response).await?).map_err(|_| Error::InvalidData)?;
            tokens.credentials()
        }
        .await;
        match result {
            Ok(c) => RefreshResult::Credentials(c),
            Err(_) => RefreshResult::Failure(RefreshOutcome::Uncertain),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_nonpublic_endpoints_and_non_scalar_projection() {
        for u in [
            "http://example.com",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://[::1]",
            "https://user@example.com",
            "https://example.com:8443",
        ] {
            assert!(endpoint(u).is_err());
        }
        assert!(!public_ip("100.100.100.200".parse().unwrap()));
        assert!(!public_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(
            project(
                &serde_json::json!({"allowed":"yes","token":"secret"}),
                &["/allowed".into()]
            )
            .unwrap()
                == vec![("/allowed".into(), "yes".into())]
        );
        assert!(
            project(
                &serde_json::json!({"object":{"token":"secret"}}),
                &["/object".into()]
            )
            .is_err()
        );
    }
    #[test]
    fn configuration_and_authorization_are_bounded() {
        let mut c = OAuthConfiguration::salesforce("https://fixture.my.salesforce.com").unwrap();
        let url = c
            .authorization(
                "client",
                "https://identity.example/callback",
                "state",
                "nonce",
                "challenge",
            )
            .unwrap();
        let u = reqwest::Url::parse(&url).unwrap();
        assert!(
            u.query_pairs()
                .any(|(k, v)| k == "code_challenge_method" && v == "S256")
        );
        c.response_fields = vec!["/access_token".into()];
        assert!(c.validate().is_err());
        c.response_fields = vec!["/name".into()];
        c.authorization_url.push_str("?state=attacker");
        assert!(
            c.authorization("c", "https://identity.example/cb", "s", "n", "p")
                .is_err()
        );
        assert!(
            project(
                &serde_json::json!({"name":"x".repeat(4097)}),
                &["/name".into()]
            )
            .is_err()
        );
        assert!(project(&serde_json::json!({}), &["/name".into()]).is_err());
    }
    #[test]
    fn invalid_token_types_and_lifetimes_are_rejected() {
        for (kind, lifetime) in [("MAC", 300), ("Bearer", 0), ("Bearer", 86401)] {
            assert!(
                Tokens {
                    access_token: "access".into(),
                    refresh_token: Some("refresh".into()),
                    token_type: kind.into(),
                    expires_in: Some(lifetime),
                    scope: None
                }
                .credentials()
                .is_err()
            );
        }
    }
    #[test]
    fn salesforce_preset_is_bound_to_my_domain() {
        assert!(
            OAuthConfiguration::salesforce("https://example.my.salesforce.com")
                .unwrap()
                .validate()
                .is_ok()
        );
        assert!(OAuthConfiguration::salesforce("https://example.com").is_err());
    }
}
