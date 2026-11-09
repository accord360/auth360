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
    // Only the fixed Salesforce preset may discover expiry this way. Never follow
    // instance_url/id values returned alongside credentials to another origin.
    fn salesforce_introspection_url(&self) -> Result<String, Error> {
        let token = endpoint(&self.token_url)?;
        let origin = token.origin().ascii_serialization();
        let preset = Self::salesforce(&origin)?;
        if self.token_url != preset.token_url
            || self.authorization_url != preset.authorization_url
            || self.identity_url != preset.identity_url
            || self.subject_pointer != preset.subject_pointer
        {
            return Err(Error::InvalidData);
        }
        Ok(format!("{origin}/services/oauth2/introspect"))
    }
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
#[derive(Deserialize)]
struct Introspection {
    active: bool,
    client_id: Option<String>,
    exp: Option<i64>,
    scope: Option<String>,
}
impl Introspection {
    fn apply(self, tokens: &mut Tokens, client_id: &str, now: i64) -> Result<(), Error> {
        // Whole-second clocks round down; leave one second for persistence.
        let remaining = self
            .exp
            .and_then(|exp| exp.checked_sub(now)?.checked_sub(1));
        if !self.active
            || self.client_id.as_deref() != Some(client_id)
            || !remaining.is_some_and(|seconds| (1..=86400).contains(&seconds))
        {
            return Err(Error::InvalidData);
        }
        let scopes = |value: &str| {
            identity_core_domain::provider_scope::ProviderScopes::new(
                value.split_ascii_whitespace().map(str::to_owned).collect(),
            )
            .map(|scopes| scopes.values())
            .map_err(|_| Error::InvalidData)
        };
        let actual = self.scope.ok_or(Error::InvalidData)?;
        let actual_scopes = scopes(&actual)?;
        if let Some(original) = &tokens.scope
            && scopes(original)? != actual_scopes
        {
            return Err(Error::InvalidData);
        }
        tokens.scope = Some(actual);
        tokens.expires_in = remaining.and_then(|value| u32::try_from(value).ok());
        Ok(())
    }
}
impl Tokens {
    async fn resolve_expiry(
        &mut self,
        c: &OAuthConfiguration,
        client_id: &str,
        secret: &ProviderSecret,
    ) -> Result<(), Error> {
        if self.expires_in.is_some() {
            return Ok(());
        }
        let url = c.salesforce_introspection_url()?;
        // Validate credential shape before forwarding it even to the fixed endpoint.
        let access = ProviderSecret::new(self.access_token.clone())?;
        if !self.token_type.eq_ignore_ascii_case("bearer") {
            return Err(Error::InvalidData);
        }
        let response = client(&url)
            .await?
            .post(&url)
            .form(&[
                ("token", access.expose()),
                ("token_type_hint", "access_token"),
                ("client_id", client_id),
                ("client_secret", secret.expose()),
            ])
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        let introspection: Introspection =
            serde_json::from_slice(&body(response).await?).map_err(|_| Error::InvalidData)?;
        introspection.apply(self, client_id, jiff::Timestamp::now().as_second())
    }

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
    fn reconnect_scopes_match(&self, requested: &[String], actual: &[String]) -> bool {
        let Self::Custom(c) = self else {
            return requested == actual;
        };
        if c.salesforce_introspection_url().is_err() {
            return requested == actual;
        }
        // Salesforce documents profile and id as synonymous identity scopes and
        // returns id even when profile was requested. This is not subset matching:
        // missing or additional permissions must still reject the reconnect.
        let canonical = |scopes: &[String]| {
            scopes
                .iter()
                .map(|scope| {
                    if scope == "profile" {
                        "id".to_owned()
                    } else {
                        scope.clone()
                    }
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        canonical(requested) == canonical(actual)
    }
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
        .await
        .map_err(|error| exchange_failure("token_request", error))?;
        let mut tokens: Tokens = serde_json::from_slice(
            &body(response)
                .await
                .map_err(|error| exchange_failure("token_response", error))?,
        )
        .map_err(|_| exchange_failure("token_decode", Error::InvalidData))?;
        tokens
            .resolve_expiry(c, &r.client_id, &r.client_secret)
            .await
            .map_err(|error| exchange_failure("token_expiry", error))?;
        let expiry_checked = std::time::Instant::now();
        let scopes: Vec<String> = tokens
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_else(|| c.scopes.clone());
        if identity_core_domain::provider_scope::ProviderScopes::new(scopes.clone()).is_err() {
            return Err(Error::InvalidData);
        }
        let mut credentials = tokens
            .credentials()
            .map_err(|error| exchange_failure("token_validation", error))?;
        if credentials.refresh_token.is_none() {
            return Err(exchange_failure(
                "refresh_token_missing",
                Error::InvalidData,
            ));
        }
        let response = client(&c.identity_url)
            .await?
            .get(&c.identity_url)
            .bearer_auth(credentials.access_token.expose())
            .send()
            .await
            .map_err(|_| exchange_failure("identity_request", Error::Unavailable))?;
        let identity: serde_json::Value = serde_json::from_slice(
            &body(response)
                .await
                .map_err(|error| exchange_failure("identity_response", error))?,
        )
        .map_err(|_| exchange_failure("identity_decode", Error::InvalidData))?;
        let subject = identity
            .pointer(&c.subject_pointer)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control))
            .ok_or_else(|| exchange_failure("identity_subject", Error::InvalidData))?
            .to_owned();
        // The identity request consumes some of the measured upstream lifetime.
        let elapsed = u32::try_from(expiry_checked.elapsed().as_secs().saturating_add(1))
            .map_err(|_| Error::InvalidData)?;
        credentials.expires_in = credentials
            .expires_in
            .checked_sub(elapsed)
            .filter(|remaining| *remaining > 0)
            .ok_or(Error::InvalidData)?;
        Ok(ConnectedCredentials {
            account_email: account_email(&identity),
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
            let mut tokens: Tokens =
                serde_json::from_slice(&body(response).await?).map_err(|_| Error::InvalidData)?;
            tokens
                .resolve_expiry(c, &r.client_id, &r.client_secret)
                .await?;
            tokens.credentials()
        }
        .await;
        match result {
            Ok(c) => RefreshResult::Credentials(c),
            Err(_) => RefreshResult::Failure(RefreshOutcome::Uncertain),
        }
    }
}

/// Bounded provider-returned display metadata, never identity or authorization.
fn account_email(identity: &serde_json::Value) -> Option<String> {
    let email = identity.get("email")?.as_str()?;
    let (local, domain) = email.split_once('@')?;
    (!local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && email.len() <= 320
        && !email.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then(|| email.to_owned())
}

fn exchange_failure(stage: &'static str, error: Error) -> Error {
    // Only static stages and our two sanitized port categories; never upstream
    // messages, response bodies, URLs, codes, identifiers or credentials.
    tracing::warn!(stage, category = ?error, "OAuth connection exchange failed");
    error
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
    fn salesforce_reconnect_accepts_only_documented_identity_alias() {
        let config = OAuthConfiguration::salesforce("https://fixture.my.salesforce.com").unwrap();
        let provider = OAuthConnector::new(Some(config.clone())).unwrap();
        let scopes = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        let requested = scopes(&["openid", "profile", "refresh_token"]);
        let actual = scopes(&["id", "openid", "refresh_token"]);
        assert!(provider.reconnect_scopes_match(&requested, &actual));
        assert!(!provider.reconnect_scopes_match(&requested, &scopes(&["id", "openid"])));
        assert!(!provider.reconnect_scopes_match(
            &requested,
            &scopes(&["api", "id", "openid", "refresh_token"])
        ));
        let mut custom = config;
        custom.identity_url = "https://example.com/userinfo".into();
        let custom = OAuthConnector::new(Some(custom)).unwrap();
        assert!(!custom.reconnect_scopes_match(&requested, &actual));
        assert!(custom.reconnect_scopes_match(&requested, &requested));
        let google = OAuthConnector::new(None).unwrap();
        assert!(!google.reconnect_scopes_match(&requested, &actual));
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

    #[test]
    fn provider_email_is_display_metadata_with_bounded_shape() {
        assert_eq!(
            account_email(&serde_json::json!({"email":"person@example.test"})).as_deref(),
            Some("person@example.test")
        );
        for value in [
            serde_json::json!({}),
            serde_json::json!({"email":42}),
            serde_json::json!({"email":"not-email"}),
            serde_json::json!({"email":"a@b@c"}),
            serde_json::json!({"email":"a\n@b"}),
            serde_json::json!({"email":format!("{}@example.test", "a".repeat(320))}),
        ] {
            assert!(account_email(&value).is_none());
        }
    }
    fn salesforce_tokens() -> Tokens {
        // Salesforce's documented web-server and refresh responses omit expires_in.
        serde_json::from_value(serde_json::json!({
            "access_token": "fixture-access",
            "refresh_token": "fixture-refresh",
            "token_type": "Bearer",
            "scope": "openid profile refresh_token",
            "issued_at": "1794153000000",
            "instance_url": "https://untrusted.example"
        }))
        .unwrap()
    }

    #[test]
    fn salesforce_expiry_comes_from_active_client_bound_introspection() {
        let now = 1794153000;
        let mut tokens = salesforce_tokens();
        assert!(tokens.expires_in.is_none());
        let response: Introspection = serde_json::from_value(serde_json::json!({
            "active": true, "client_id": "fixture-client", "exp": now + 7200,
            "scope": "refresh_token profile openid"
        }))
        .unwrap();
        response.apply(&mut tokens, "fixture-client", now).unwrap();
        let credentials = tokens.credentials().unwrap();
        assert_eq!(credentials.expires_in, 7199);
        assert!(credentials.refresh_token.is_some());
        // Refresh responses can omit rotation and scope; verified introspection
        // supplies actual scopes while persistence retains the old refresh token.
        let mut refreshed = salesforce_tokens();
        refreshed.refresh_token = None;
        refreshed.scope = None;
        let response: Introspection = serde_json::from_value(serde_json::json!({
            "active": true, "client_id": "fixture-client", "exp": now + 300,
            "scope": "openid profile refresh_token"
        }))
        .unwrap();
        response
            .apply(&mut refreshed, "fixture-client", now)
            .unwrap();
        let credentials = refreshed.credentials().unwrap();
        assert_eq!(credentials.expires_in, 299);
        assert!(credentials.refresh_token.is_none());
        assert!(credentials.scopes.is_some());
    }

    #[test]
    fn salesforce_introspection_rejects_unknown_expiry_identity_and_scope() {
        let now = 1794153000;
        for change in [
            serde_json::json!({"active": false}),
            serde_json::json!({"client_id": "other-client"}),
            serde_json::json!({"client_id": null}),
            serde_json::json!({"exp": null}),
            serde_json::json!({"exp": now}),
            serde_json::json!({"exp": now + 1}),
            serde_json::json!({"exp": i64::MIN}),
            serde_json::json!({"exp": now + 86402}),
            serde_json::json!({"scope": "openid profile refresh_token api"}),
            serde_json::json!({"scope": null}),
        ] {
            let mut response = serde_json::json!({
                "active": true, "client_id": "fixture-client", "exp": now + 7200,
                "scope": "openid profile refresh_token"
            });
            response
                .as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            let response: Introspection = serde_json::from_value(response).unwrap();
            assert!(
                response
                    .apply(&mut salesforce_tokens(), "fixture-client", now)
                    .is_err()
            );
        }
        assert!(salesforce_tokens().credentials().is_err());
    }

    #[test]
    fn expiry_discovery_never_uses_untrusted_or_generic_provider_urls() {
        let c = OAuthConfiguration::salesforce("https://fixture.my.salesforce.com").unwrap();
        assert_eq!(
            c.salesforce_introspection_url().unwrap(),
            "https://fixture.my.salesforce.com/services/oauth2/introspect"
        );
        for field in ["authorization", "token", "identity", "subject"] {
            let mut changed = c.clone();
            match field {
                "authorization" => {
                    changed.authorization_url =
                        "https://other.my.salesforce.com/services/oauth2/authorize".into()
                }
                "token" => changed.token_url.push_str("?redirect=elsewhere"),
                "identity" => {
                    changed.identity_url =
                        "https://other.my.salesforce.com/services/oauth2/userinfo".into()
                }
                _ => changed.subject_pointer = "/id".into(),
            }
            assert!(changed.salesforce_introspection_url().is_err());
        }
        assert!(
            OAuthConfiguration::google(vec!["openid".into()])
                .unwrap()
                .salesforce_introspection_url()
                .is_err()
        );
    }
}
