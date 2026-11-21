//! Bounded upstream access with no redirects/proxies and DNS pinned to checked public addresses.
use customer_identity_application::{
    administration::AdministrationError as Error,
    provider::{ProviderDiscovery, ProviderMetadata},
};
use customer_identity_domain::provider::ProviderRegistration;
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
/// Explicit network policy. A local fixture origin must be authorized by local-only composition.
#[derive(Clone)]
pub struct ProviderNetwork {
    /// Explicit injected operation instruments.
    measurements: crate::telemetry::Measurements,
    /// Exact loopback fixture origin, absent in production.
    fixture_origin: Option<String>,
}
impl Default for ProviderNetwork {
    fn default() -> Self {
        Self {
            fixture_origin: None,
            measurements: crate::telemetry::Measurements::disabled(),
        }
    }
}
impl ProviderNetwork {
    /// Attaches deployment-owned telemetry without changing network policy.
    pub fn with_measurements(mut self, measurements: crate::telemetry::Measurements) -> Self {
        self.measurements = measurements;
        self
    }
    /// Creates a production policy with no local-network exception.
    pub fn production() -> Self {
        Self::default()
    }
    /// Creates an explicit local-only loopback fixture policy; callers must enforce deployment mode.
    pub fn local_fixture(origin: String) -> Result<Self, Error> {
        let url = url::Url::parse(&origin).map_err(|_| Error::Invalid)?;
        if url.scheme() != "http"
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || !url
                .host_str()
                .is_some_and(|h| h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
            || url.origin().ascii_serialization() != origin
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            fixture_origin: Some(origin),
            measurements: crate::telemetry::Measurements::disabled(),
        })
    }
    /// Exposes only the exact exception for pure registration validation.
    pub fn fixture_origin(&self) -> Option<&str> {
        self.fixture_origin.as_deref()
    }
    /// Validates an endpoint against the issuer's narrow provider-specific origin allowlist.
    pub(crate) fn endpoint(
        &self,
        registration: &ProviderRegistration,
        value: &str,
    ) -> Result<url::Url, Error> {
        let url = url::Url::parse(value).map_err(|_| Error::Invalid)?;
        let issuer = url::Url::parse(&registration.issuer).map_err(|_| Error::Invalid)?;
        if value.len() > 2048
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
        {
            return Err(Error::Invalid);
        }
        let origin = url.origin().ascii_serialization();
        let allowed = match registration.kind.as_str() {
            "google" => [
                "https://accounts.google.com",
                "https://oauth2.googleapis.com",
                "https://www.googleapis.com",
            ]
            .contains(&origin.as_str()),
            "microsoft" => origin == "https://login.microsoftonline.com",
            "oidc" => origin == issuer.origin().ascii_serialization(),
            _ => false,
        };
        if !allowed
            || (url.scheme() != "https" && self.fixture_origin.as_deref() != Some(origin.as_str()))
        {
            return Err(Error::Invalid);
        }
        Ok(url)
    }
    /// Builds a per-origin client after bounded resolution, pinning exactly the checked IP set.
    async fn client(&self, url: &url::Url) -> Result<reqwest::Client, Error> {
        let host = url.host_str().ok_or(Error::Invalid)?;
        let port = url.port_or_known_default().ok_or(Error::Invalid)?;
        let addresses: Vec<SocketAddr> = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?
        .take(17)
        .collect();
        let fixture =
            self.fixture_origin.as_deref() == Some(url.origin().ascii_serialization().as_str());
        if addresses.is_empty()
            || addresses.len() > 16
            || addresses.iter().any(|address| {
                if fixture {
                    !address.ip().is_loopback()
                } else {
                    !public_address(address.ip())
                }
            })
        {
            return Err(Error::Invalid);
        }
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .resolve_to_addrs(host, &addresses)
            .build()
            .map_err(|_| Error::Unavailable)
    }
    /// Reads at most 64 KiB and does not expose upstream errors or bodies in diagnostics.
    pub(crate) async fn json(
        &self,
        url: &url::Url,
        form: Option<&[(&str, &str)]>,
    ) -> Result<serde_json::Value, Error> {
        self.measurements
            .observe(
                crate::telemetry::Operation::Provider,
                self.json_inner(url, form),
            )
            .await
    }
    /// Bounded provider request; never instrument request parameters.
    async fn json_inner(
        &self,
        url: &url::Url,
        form: Option<&[(&str, &str)]>,
    ) -> Result<serde_json::Value, Error> {
        let client = self.client(url).await?;
        let request = match form {
            Some(form) => client.post(url.clone()).form(form),
            None => client.get(url.clone()),
        };
        let mut response = request
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() || response.content_length().is_some_and(|n| n > 65536) {
            return Err(Error::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if bytes.len() + chunk.len() > 65536 {
                return Err(Error::Unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)
    }
}
/// Conservatively excludes private, special-purpose, translation and documentation address space.
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 0 || b == 168 || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            (s[0] & 0xe000) == 0x2000
                && s[0] != 0x2002
                && s[0] != 0x3fff
                && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
        }
    }
}
/// Only the discovery fields needed for the supported authorization-code flow.
#[derive(Deserialize)]
struct Discovery {
    /// Exact issuer.
    issuer: String,
    /// Browser endpoint.
    authorization_endpoint: String,
    /// Code exchange endpoint.
    token_endpoint: String,
    /// Public key set endpoint.
    jwks_uri: String,
    /// Required authorization code support.
    response_types_supported: Vec<String>,
    /// Required signed ID-token algorithms.
    id_token_signing_alg_values_supported: Vec<String>,
    /// Token authentication advertised by the provider; omission uses the OIDC default.
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}
impl ProviderDiscovery for ProviderNetwork {
    async fn discover(&self, input: &ProviderRegistration) -> Result<ProviderMetadata, Error> {
        if !input.validate(self.fixture_origin()) {
            return Err(Error::Invalid);
        }
        let url = self.endpoint(
            input,
            &format!("{}/.well-known/openid-configuration", input.issuer),
        )?;
        let value: Discovery =
            serde_json::from_value(self.json(&url, None).await?).map_err(|_| Error::Unavailable)?;
        if value.issuer != input.issuer
            || !value.response_types_supported.iter().any(|v| v == "code")
            || !value
                .id_token_signing_alg_values_supported
                .iter()
                .any(|v| v == "RS256" || v == "ES256")
            || value
                .token_endpoint_auth_methods_supported
                .as_ref()
                .is_none_or(|values| !values.iter().any(|v| v == "client_secret_post"))
        {
            return Err(Error::Invalid);
        }
        for endpoint in [
            &value.authorization_endpoint,
            &value.token_endpoint,
            &value.jwks_uri,
        ] {
            self.endpoint(input, endpoint)?;
        }
        Ok(ProviderMetadata {
            issuer: value.issuer,
            authorization_endpoint: value.authorization_endpoint,
            token_endpoint: value.token_endpoint,
            jwks_uri: value.jwks_uri,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Public-address policy rejects private, metadata, transition and documentation ranges.
    #[test]
    fn address_and_issuer_policy_is_conservative() {
        for value in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "203.0.113.1",
            "::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "2001:db8::1",
            "fc00::1",
        ] {
            assert!(!public_address(value.parse().unwrap()), "{value}");
        }
        for value in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public_address(value.parse().unwrap()));
        }
        let network = ProviderNetwork::production();
        let registration = ProviderRegistration {
            name: "Provider".into(),
            kind: "oidc".into(),
            issuer: "https://provider.example.test".into(),
            client_id: "client".into(),
        };
        for value in [
            "https://127.0.0.1/token",
            "https://provider.example.test@evil.test/token",
            "https://provider.example.test/token#fragment",
            "http://provider.example.test/token",
            "https://provider.example.test/token?secret=x",
        ] {
            assert!(network.endpoint(&registration, value).is_err());
        }
        assert!(ProviderNetwork::local_fixture("http://169.254.169.254".into()).is_err());
    }
    /// Controlled redirects and oversized/unsupported metadata never become usable providers.
    #[tokio::test]
    async fn discovery_rejects_redirects_bounds_and_issuer_substitution() {
        use axum::{Router, response::IntoResponse, routing::get};
        for mode in ["redirect", "large", "wrong_issuer", "unsafe_endpoint"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let issuer = origin.clone();
            let app=Router::new().route("/.well-known/openid-configuration",get(move||{let issuer=issuer.clone();async move {
                match mode {"redirect"=>axum::response::Redirect::temporary("http://169.254.169.254/latest/meta-data").into_response(),"large"=>"x".repeat(65537).into_response(),_=>axum::Json(serde_json::json!({"issuer":if mode=="wrong_issuer"{"https://evil.example.test"}else{&issuer},"authorization_endpoint":format!("{issuer}/authorize"),"token_endpoint":if mode=="unsafe_endpoint"{"http://169.254.169.254/token".into()}else{format!("{issuer}/token")},"jwks_uri":format!("{issuer}/keys"),"response_types_supported":["code"],"id_token_signing_alg_values_supported":["ES256"],"token_endpoint_auth_methods_supported":["client_secret_post"]})).into_response()}
            }}));
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let network = ProviderNetwork::local_fixture(origin.clone()).unwrap();
            let registration = ProviderRegistration {
                name: "Fixture".into(),
                kind: "oidc".into(),
                issuer: origin,
                client_id: "client".into(),
            };
            assert!(network.discover(&registration).await.is_err(), "{mode}");
            task.abort();
        }
    }
}
