//! OIDC mechanics only. Identity ownership and admission stay in the plane-specific service.
use crate::error::KernelError;
use chrono::{DateTime, Utc};
use openidconnect::{
    AccessTokenHash, AuthType, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreClientAuthMethod, CoreProviderMetadata},
};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use url::Url;

#[derive(Debug, thiserror::Error)]
#[error("identity provider request failed")]
pub(crate) struct TransportError;

#[async_trait::async_trait]
pub(crate) trait Transport: Send + Sync {
    async fn request(
        &self,
        request: openidconnect::HttpRequest,
    ) -> Result<openidconnect::HttpResponse, TransportError>;
}
struct Adapter(std::sync::Arc<dyn Transport>);
impl<'c> openidconnect::AsyncHttpClient<'c> for Adapter {
    type Error = TransportError;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<openidconnect::HttpResponse, TransportError>>
                + Send
                + 'c,
        >,
    >;
    fn call(&'c self, request: openidconnect::HttpRequest) -> Self::Future {
        let transport = self.0.clone();
        Box::pin(async move { transport.request(request).await })
    }
}
pub(crate) struct PublicHttp;
#[async_trait::async_trait]
impl Transport for PublicHttp {
    async fn request(
        &self,
        request: openidconnect::HttpRequest,
    ) -> Result<openidconnect::HttpResponse, TransportError> {
        http(request).await
    }
}

pub(super) fn valid_url(value: &str) -> Result<Url, KernelError> {
    let url = Url::parse(value).map_err(|_| KernelError::validation("Invalid provider URL"))?;
    if value.len() > 2048
        || url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port().is_some_and(|p| p != 443)
    {
        return Err(KernelError::validation(
            "Provider URLs require HTTPS without credentials or fragments",
        ));
    }
    Ok(url)
}
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0))
        }
        IpAddr::V6(v) => {
            // Restrict to global unicast; reject mapped IPv4, local and transition ranges.
            let s = v.segments();
            s[0] & 0xe000 == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && s[1] < 0x200)
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
        }
    }
}
async fn http(
    request: openidconnect::HttpRequest,
) -> Result<openidconnect::HttpResponse, TransportError> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let url = valid_url(&request.uri().to_string()).map_err(|_| TransportError)?;
        let host = url.host_str().ok_or(TransportError)?;
        let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, 443))
            .await
            .map_err(|_| TransportError)?
            .collect();
        if addresses.is_empty() || addresses.iter().any(|a| !public_address(a.ip())) {
            return Err(TransportError);
        }
        // Pin the validated DNS result to prevent rebinding between validation and connection.
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .connect_timeout(Duration::from_secs(3))
            .resolve_to_addrs(host, &addresses)
            .build()
            .map_err(|_| TransportError)?;
        let mut response = client
            .request(request.method().clone(), url)
            .headers(request.headers().clone())
            .body(request.into_body())
            .send()
            .await
            .map_err(|_| TransportError)?;
        if response.status().is_redirection()
            || response.content_length().is_some_and(|n| n > 1_048_576)
        {
            return Err(TransportError);
        }
        let mut result = openidconnect::http::Response::builder().status(response.status());
        *result.headers_mut().ok_or(TransportError)? = response.headers().clone();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| TransportError)? {
            if body.len() + chunk.len() > 1_048_576 {
                return Err(TransportError);
            }
            body.extend_from_slice(&chunk);
        }
        result.body(body).map_err(|_| TransportError)
    })
    .await
    .map_err(|_| TransportError)?
}
fn unavailable() -> KernelError {
    KernelError::unavailable_capability("identity_provider")
}
async fn discover(
    issuer: &str,
    transport: std::sync::Arc<dyn Transport>,
) -> Result<CoreProviderMetadata, KernelError> {
    let url = valid_url(issuer)?;
    if url.query().is_some() {
        return Err(KernelError::validation("Issuer cannot contain a query"));
    }
    let http = Adapter(transport);
    let metadata = CoreProviderMetadata::discover_async(
        IssuerUrl::new(issuer.into()).map_err(|_| unavailable())?,
        &http,
    )
    .await
    .map_err(|_| unavailable())?;
    valid_url(metadata.authorization_endpoint().as_str())?;
    valid_url(metadata.token_endpoint().ok_or_else(unavailable)?.as_str())?;
    Ok(metadata)
}
pub(super) async fn authorization_url(
    issuer: &str,
    client_id: &str,
    callback: &str,
    state: &str,
    nonce: &str,
    verifier: &str,
    transport: std::sync::Arc<dyn Transport>,
) -> Result<String, KernelError> {
    let metadata = discover(issuer, transport).await?;
    let client =
        CoreClient::from_provider_metadata(metadata, ClientId::new(client_id.into()), None)
            .set_redirect_uri(RedirectUrl::new(callback.into()).map_err(|_| unavailable())?);
    let state = state.to_owned();
    let nonce = nonce.to_owned();
    let (url, _, _) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state),
            move || Nonce::new(nonce),
        )
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("profile".into()))
        .set_pkce_challenge(PkceCodeChallenge::from_code_verifier_sha256(
            &PkceCodeVerifier::new(verifier.into()),
        ))
        .url();
    Ok(url.into())
}
pub(super) struct Identity {
    pub subject: String,
    pub verified_email: Option<String>,
}
pub(super) struct Exchange<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub secret: Option<String>,
    pub callback: &'a str,
    pub code: String,
    pub nonce: String,
    pub verifier: String,
    pub now: DateTime<Utc>,
}
pub(super) async fn exchange(
    input: Exchange<'_>,
    transport: std::sync::Arc<dyn Transport>,
) -> Result<Identity, KernelError> {
    let metadata = discover(input.issuer, transport.clone()).await?;
    let auth_type = if input.secret.is_none() {
        AuthType::RequestBody
    } else if metadata
        .token_endpoint_auth_methods_supported()
        .as_ref()
        .is_none_or(|m| m.contains(&CoreClientAuthMethod::ClientSecretBasic))
    {
        AuthType::BasicAuth
    } else if metadata
        .token_endpoint_auth_methods_supported()
        .as_ref()
        .is_some_and(|m| m.contains(&CoreClientAuthMethod::ClientSecretPost))
    {
        AuthType::RequestBody
    } else {
        return Err(KernelError::validation(
            "Provider requires an unsupported client authentication method",
        ));
    };
    let http = Adapter(transport);
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(input.client_id.into()),
        input.secret.map(ClientSecret::new),
    )
    .set_redirect_uri(RedirectUrl::new(input.callback.into()).map_err(|_| unavailable())?)
    .set_auth_type(auth_type);
    let token = client
        .exchange_code(AuthorizationCode::new(input.code))
        .map_err(|_| unavailable())?
        .set_pkce_verifier(PkceCodeVerifier::new(input.verifier))
        .request_async(&http)
        .await
        .map_err(|_| unavailable())?;
    let id = token
        .id_token()
        .ok_or_else(KernelError::invalid_credentials)?;
    let verifier = client.id_token_verifier().set_time_fn(move || input.now);
    let claims = id
        .claims(&verifier, &Nonce::new(input.nonce))
        .map_err(|_| KernelError::invalid_credentials())?;
    if claims.issue_time() > input.now + chrono::Duration::seconds(60)
        || claims.issue_time() < input.now - chrono::Duration::minutes(10)
        || claims.subject().as_str().is_empty()
        || claims.subject().as_str().len() > 512
    {
        return Err(KernelError::invalid_credentials());
    }
    if let Some(expected) = claims.access_token_hash() {
        let actual = AccessTokenHash::from_token(
            token.access_token(),
            id.signing_alg()
                .map_err(|_| KernelError::invalid_credentials())?,
            id.signing_key(&verifier)
                .map_err(|_| KernelError::invalid_credentials())?,
        )
        .map_err(|_| KernelError::invalid_credentials())?;
        if actual != *expected {
            return Err(KernelError::invalid_credentials());
        }
    }
    Ok(Identity {
        subject: claims.subject().as_str().into(),
        verified_email: if claims.email_verified() == Some(true) {
            claims.email().map(|e| e.as_str().into())
        } else {
            None
        },
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_local_addresses_and_unsafe_urls() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!public_address(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_address("8.8.8.8".parse().unwrap()));
        for url in [
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com/#secret",
            "https://example.com:444/",
        ] {
            assert!(valid_url(url).is_err());
        }
    }
}
