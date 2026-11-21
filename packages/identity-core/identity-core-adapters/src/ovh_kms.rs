//! OVH regional KMS custody. Private keys stay remote; errors contain no provider data.
use crate::{envelope::context_bytes, signing::verify_es256};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
    signing::{Es256Signer, SigningMaterial},
};
use reqwest::Method;
use serde_json::{Value, json};
use std::{future::Future, time::Duration};
use uuid::Uuid;

/// Narrow transport; fixtures can exercise real signatures without a live KMS account.
pub trait OvhTransport: Send + Sync {
    /// A fixed metadata (`""` or `"public"`) or cryptographic operation.
    /// Response allocation must be bounded; `"public"` requests only a public JWK.
    fn call(
        &self,
        key: Uuid,
        operation: &'static str,
        body: Option<Value>,
    ) -> impl Future<Output = Result<Value, DependencyError>> + Send;
}

/// TLS-verified regional data-plane client with a dedicated mounted mTLS identity.
/// Deliberately has no Debug implementation and never logs request/response bodies.
pub struct OvhHttp {
    client: reqwest::Client,
    endpoint: url::Url,
    domain: Uuid,
}
impl OvhHttp {
    /// Validate an operator-selected regional endpoint, never a per-request URL.
    pub fn endpoint(value: &str) -> Result<url::Url, DependencyError> {
        let url = url::Url::parse(value).map_err(|_| DependencyError::Unavailable)?;
        let host = url.host_str().ok_or(DependencyError::Unavailable)?;
        let region = host
            .strip_suffix(".okms.ovh.net")
            .or_else(|| host.strip_suffix(".okms.ovh.us"));
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || url.port().is_some_and(|port| port != 443)
            || !region.is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(DependencyError::Unavailable);
        }
        Ok(url)
    }
    /// Construct from bounded PEM inputs. No implicit token/AWS/local fallback exists.
    pub fn connect(
        endpoint: &str,
        domain: Uuid,
        certificate: &[u8],
        private_key: &[u8],
    ) -> Result<Self, DependencyError> {
        if domain.is_nil()
            || certificate.is_empty()
            || private_key.is_empty()
            || certificate.len() > 65536
            || private_key.len() > 65536
        {
            return Err(DependencyError::Unavailable);
        }
        let mut pem = certificate.to_vec();
        pem.push(b'\n');
        pem.extend_from_slice(private_key);
        let identity =
            reqwest::Identity::from_pem(&pem).map_err(|_| DependencyError::Unavailable)?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .identity(identity)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(Self {
            client,
            endpoint: Self::endpoint(endpoint)?,
            domain,
        })
    }
}
impl OvhTransport for OvhHttp {
    async fn call(
        &self,
        key: Uuid,
        operation: &'static str,
        body: Option<Value>,
    ) -> Result<Value, DependencyError> {
        let (method, url) = request_target(&self.endpoint, self.domain, key, operation)?;
        let mut request = self.client.request(method, url);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        if !response.status().is_success() || response.content_length().is_some_and(|n| n > 65536) {
            return Err(DependencyError::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| DependencyError::Unavailable)?
        {
            if bytes.len() + chunk.len() > 65536 {
                return Err(DependencyError::Unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| DependencyError::Unavailable)
    }
}

fn request_target(
    endpoint: &url::Url,
    domain: Uuid,
    key: Uuid,
    operation: &str,
) -> Result<(Method, url::Url), DependencyError> {
    if !matches!(operation, "" | "public" | "encrypt" | "decrypt" | "sign") || key.is_nil() {
        return Err(DependencyError::Unavailable);
    }
    let mut url = endpoint
        .join(&format!("api/{domain}/v1/servicekey/{key}"))
        .map_err(|_| DependencyError::Unavailable)?;
    let method = match operation {
        "" => Method::GET,
        "public" => {
            url.set_query(Some("format=jwk"));
            Method::GET
        }
        _ => {
            url.set_path(&format!("{}/{operation}", url.path()));
            if operation == "sign" {
                url.set_query(Some("format=raw"));
            }
            Method::POST
        }
    };
    Ok((method, url))
}

/// Versioned remote custody with exact wrapping/signing key allowlists.
pub struct OvhCustody<T> {
    transport: T,
    wrapping: Uuid,
    signing: Vec<Uuid>,
}
impl<T: OvhTransport> OvhCustody<T> {
    /// Envelope-only custody accepts no signing references.
    pub fn envelope_only(transport: T, wrapping: Uuid) -> Result<Self, DependencyError> {
        if wrapping.is_nil() {
            return Err(DependencyError::Unavailable);
        }
        Ok(Self {
            transport,
            wrapping,
            signing: vec![],
        })
    }
    /// Admit only independent immutable UUID references, never mutable aliases.
    pub fn new(transport: T, wrapping: Uuid, signing: Vec<Uuid>) -> Result<Self, DependencyError> {
        if wrapping.is_nil()
            || signing.is_empty()
            || signing.len() > 100
            || signing.iter().any(|key| key.is_nil() || *key == wrapping)
            || signing
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != signing.len()
        {
            return Err(DependencyError::Unavailable);
        }
        Ok(Self {
            transport,
            wrapping,
            signing,
        })
    }
    /// Prove remote key usability before serving; no protected records are persisted.
    pub async fn check(&self) -> Result<(), DependencyError> {
        use identity_core_application::ports::opaque_token::{TokenContext, TokenPurpose};
        use identity_core_domain::identity::{IdentityId, IdentityScope};
        let context = EnvelopeContext {
            token: TokenContext {
                scope: IdentityScope::Management,
                subject: IdentityId::from_uuid(Uuid::nil()),
                purpose: TokenPurpose::SigningKey,
            },
            record: IdentityId::from_uuid(Uuid::nil()),
        };
        let proof = b"identity-core-ovh-envelope-readiness-v1";
        let cipher = self.seal(context, proof).await?;
        if self.open(context, &cipher).await? != proof {
            return Err(DependencyError::Unavailable);
        }
        for key in &self.signing {
            self.provision(context, Some(&key.to_string())).await?;
        }
        Ok(())
    }
    async fn call(
        &self,
        key: Uuid,
        op: &'static str,
        body: Option<Value>,
    ) -> Result<Value, DependencyError> {
        tokio::time::timeout(Duration::from_secs(5), self.transport.call(key, op, body))
            .await
            .map_err(|_| DependencyError::Unavailable)?
    }
    async fn metadata(&self, key: Uuid, signing: bool) -> Result<Value, DependencyError> {
        // OVH omits public keys from ordinary metadata. Request JWK only for
        // signing keys; symmetric metadata must never request key export.
        let value = self
            .call(key, if signing { "public" } else { "" }, None)
            .await?;
        let attrs = &value["attributes"];
        if value["id"].as_str() != Some(key.to_string().as_str())
            || attrs["extractable"].as_bool() != Some(false)
            || value.get("state").is_some_and(|v| v != "active")
            || attrs.get("state").is_some_and(|v| v != "active")
            || value["type"] != if signing { "EC" } else { "oct" }
            || value["class"] != if signing { "KEY_PAIR" } else { "SECRET_KEY" }
        {
            return Err(DependencyError::Unavailable);
        }
        let ops = value["operations"]
            .as_array()
            .ok_or(DependencyError::Unavailable)?;
        if !(if signing {
            ["sign", "verify"]
        } else {
            ["encrypt", "decrypt"]
        })
        .iter()
        .all(|op| ops.iter().any(|v| v == op))
        {
            return Err(DependencyError::Unavailable);
        }
        // Metadata without a state field is not proof of activation: every operation
        // still goes to the KMS, which rejects inactive keys. Signing is locally verified.
        Ok(value)
    }
    async fn signature(
        &self,
        key: Uuid,
        public: &[u8],
        message: &[u8],
    ) -> Result<[u8; 64], DependencyError> {
        if message.len() > 65536 {
            return Err(DependencyError::Unavailable);
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, message);
        let value = self
            .call(
                key,
                "sign",
                Some(json!({"alg":"ES256","isdigest":true,"message":STANDARD.encode(digest)})),
            )
            .await?;
        let fixed: [u8; 64] = STANDARD
            .decode(text(&value, "signature", 256)?)
            .map_err(|_| DependencyError::Unavailable)?
            .try_into()
            .map_err(|_| DependencyError::Unavailable)?;
        verify_es256(public, message, &fixed)?;
        Ok(fixed)
    }
}

fn text<'a>(value: &'a Value, field: &str, max: usize) -> Result<&'a str, DependencyError> {
    value[field]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= max)
        .ok_or(DependencyError::Unavailable)
}

fn owner_context(context: EnvelopeContext) -> String {
    // The regional API permits at most 64 context characters. A digest binds
    // every canonical owner field without truncating that identity or exporting it.
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        &context_bytes(context),
    ))
}
impl<T: OvhTransport> SecretEnvelope for OvhCustody<T> {
    async fn seal(
        &self,
        context: EnvelopeContext,
        plain: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        if plain.len() > 4096 {
            return Err(DependencyError::Unavailable);
        }
        self.metadata(self.wrapping, false).await?;
        let result = self
            .call(
                self.wrapping,
                "encrypt",
                Some(json!({"plaintext":STANDARD.encode(plain),"context":owner_context(context)})),
            )
            .await?;
        let cipher = text(&result, "ciphertext", 6144)?;
        let mut out = b"OVH1".to_vec();
        out.extend_from_slice(self.wrapping.as_bytes());
        out.extend_from_slice(cipher.as_bytes());
        Ok(out)
    }
    async fn open(
        &self,
        context: EnvelopeContext,
        cipher: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        if !(21..=6164).contains(&cipher.len())
            || &cipher[..4] != b"OVH1"
            || &cipher[4..20] != self.wrapping.as_bytes()
        {
            return Err(DependencyError::Unavailable);
        }
        let cipher =
            std::str::from_utf8(&cipher[20..]).map_err(|_| DependencyError::Unavailable)?;
        let result = self
            .call(
                self.wrapping,
                "decrypt",
                Some(json!({"ciphertext":cipher,"context":owner_context(context)})),
            )
            .await?;
        let plain = STANDARD
            .decode(
                result["plaintext"]
                    .as_str()
                    .filter(|v| v.len() <= 5464)
                    .ok_or(DependencyError::Unavailable)?,
            )
            .map_err(|_| DependencyError::Unavailable)?;
        if plain.len() > 4096 {
            return Err(DependencyError::Unavailable);
        }
        Ok(plain)
    }
}
impl<T: OvhTransport> Es256Signer for OvhCustody<T> {
    async fn provision(
        &self,
        context: EnvelopeContext,
        reference: Option<&str>,
    ) -> Result<SigningMaterial, DependencyError> {
        let raw = reference.ok_or(DependencyError::Unavailable)?;
        let key = Uuid::parse_str(raw).map_err(|_| DependencyError::Unavailable)?;
        if raw != key.to_string() || !self.signing.contains(&key) {
            return Err(DependencyError::Unavailable);
        }
        let metadata = self.metadata(key, true).await?;
        if metadata["curve"] != "P-256" {
            return Err(DependencyError::Unavailable);
        }
        let keys = metadata["keys"]
            .as_array()
            .filter(|v| v.len() == 1)
            .ok_or(DependencyError::Unavailable)?;
        let jwk = &keys[0];
        if jwk["kty"] != "EC"
            || jwk["crv"] != "P-256"
            || jwk["kid"] != raw
            || ["d", "k", "p", "q", "dp", "dq", "qi"]
                .iter()
                .any(|f| jwk.get(f).is_some_and(|v| !v.is_null()))
        {
            return Err(DependencyError::Unavailable);
        }
        let mut public = vec![4];
        for field in ["x", "y"] {
            let coordinate = URL_SAFE_NO_PAD
                .decode(text(jwk, field, 43)?)
                .map_err(|_| DependencyError::Unavailable)?;
            if coordinate.len() != 32 {
                return Err(DependencyError::Unavailable);
            }
            public.extend(coordinate);
        }
        // Prove usable, matching remote private authority; public metadata alone
        // must not activate a disabled key or admit an invalid curve point.
        self.signature(key, &public, b"identity-core-ovh-signing-readiness-v1")
            .await?;
        Ok(SigningMaterial {
            public_key: public,
            protected: self.seal(context, raw.as_bytes()).await?,
        })
    }
    async fn sign(
        &self,
        context: EnvelopeContext,
        material: &SigningMaterial,
        message: &[u8],
    ) -> Result<[u8; 64], DependencyError> {
        let reference = self.open(context, &material.protected).await?;
        let reference =
            std::str::from_utf8(&reference).map_err(|_| DependencyError::Unavailable)?;
        let key = Uuid::parse_str(reference).map_err(|_| DependencyError::Unavailable)?;
        if reference != key.to_string() || !self.signing.contains(&key) {
            return Err(DependencyError::Unavailable);
        }
        self.signature(key, &material.public_key, message).await
    }
}

#[cfg(test)]
mod transport_contract_tests {
    use super::*;

    #[test]
    fn regional_metadata_format_is_explicit_without_exporting_symmetric_keys() {
        let endpoint = OvhHttp::endpoint("https://ap-south-mum.okms.ovh.net").unwrap();
        let domain = Uuid::from_u128(1);
        let key = Uuid::from_u128(2);
        let (method, public) = request_target(&endpoint, domain, key, "public").unwrap();
        assert_eq!(method, Method::GET);
        assert_eq!(public.query(), Some("format=jwk"));
        assert!(public.path().ends_with(&format!("/servicekey/{key}")));
        let (method, metadata) = request_target(&endpoint, domain, key, "").unwrap();
        assert_eq!(method, Method::GET);
        assert_eq!(metadata.query(), None);
        let (method, signature) = request_target(&endpoint, domain, key, "sign").unwrap();
        assert_eq!(method, Method::POST);
        assert_eq!(signature.query(), Some("format=raw"));
        assert!(request_target(&endpoint, domain, key, "public?format=pem").is_err());
    }
}
