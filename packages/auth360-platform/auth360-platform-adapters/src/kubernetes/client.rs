//! Narrow namespaced Kubernetes transport; no shell, force apply or cluster operations.
use crate::deployments::Error;
use reqwest::{Client, Method, StatusCode};
use serde_json::Value;
use std::{io::Read, path::Path, time::Duration};
/// Bound mounted credential input before allocation; never include paths in errors.
pub(super) fn read(path: &Path) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| Error::Unavailable)?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}
/// In-cluster TLS client. No credential-bearing Debug implementation.
pub struct Kubernetes {
    client: Client,
    origin: String,
    namespace: String,
    #[cfg(test)]
    fixture_token: Option<String>,
}
impl Kubernetes {
    /// Only the fixed in-cluster API and mounted CA/token are accepted in production.
    pub fn connect(namespace: &str) -> Result<Self, Error> {
        if !dns_label(namespace) {
            return Err(Error::Invalid);
        }
        let ca = reqwest::Certificate::from_pem(&read(Path::new(
            "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        ))?)
        .map_err(|_| Error::Invalid)?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|_| Error::Unavailable)?;

        Ok(Self {
            client,
            origin: "https://kubernetes.default.svc".into(),
            namespace: namespace.into(),
            #[cfg(test)]
            fixture_token: None,
        })
    }
    fn token(&self) -> Result<String, Error> {
        String::from_utf8(read(Path::new(
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        ))?)
        .map_err(|_| Error::Unavailable)
    }
    #[cfg(test)]
    pub(super) fn is_fixture(&self) -> bool {
        self.fixture_token.is_some()
    }
    #[cfg(test)]
    pub(super) fn fixture(origin: String) -> Self {
        Self {
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            origin,
            namespace: "auth360-managed".into(),
            fixture_token: Some("fixture-token".into()),
        }
    }
    /// Construct only a fixed approved namespaced collection path.
    fn path(&self, kind: &str, name: Option<&str>) -> Result<String, Error> {
        let prefix = match kind {
            "Secret" => "api/v1",
            "Service" => "api/v1",
            "Deployment" => "apis/apps/v1",
            "Ingress" | "NetworkPolicy" => "apis/networking.k8s.io/v1",
            "CiliumNetworkPolicy" => "apis/cilium.io/v2",
            "Cluster" | "ScheduledBackup" => "apis/postgresql.cnpg.io/v1",
            _ => return Err(Error::Invalid),
        };
        let resource = match kind {
            "Secret" => "secrets",
            "Service" => "services",
            "Deployment" => "deployments",
            "Ingress" => "ingresses",
            "NetworkPolicy" => "networkpolicies",
            "CiliumNetworkPolicy" => "ciliumnetworkpolicies",
            "Cluster" => "clusters",
            "ScheduledBackup" => "scheduledbackups",
            _ => unreachable!(),
        };
        if name.is_some_and(|v| !dns_label(v)) {
            return Err(Error::Invalid);
        }
        Ok(format!(
            "{}/{prefix}/namespaces/{}/{resource}{}",
            self.origin,
            self.namespace,
            name.map(|v| format!("/{v}")).unwrap_or_default()
        ))
    }
    /// Bounded response including errors. Raw API diagnostics never escape this boundary.
    pub async fn request(
        &self,
        method: Method,
        kind: &str,
        name: Option<&str>,
        value: Option<&Value>,
    ) -> Result<Option<Value>, Error> {
        // Projected service-account tokens rotate; never retain the startup token.
        let token = {
            #[cfg(test)]
            if let Some(token) = &self.fixture_token {
                token.clone()
            } else {
                self.token()?
            }
            #[cfg(not(test))]
            self.token()?
        };
        let mut request = self
            .client
            .request(method, self.path(kind, name)?)
            .bearer_auth(token.trim());
        if let Some(value) = value {
            let bytes = serde_json::to_vec(value).map_err(|_| Error::Invalid)?;
            if bytes.len() > 1024 * 1024 {
                return Err(Error::Invalid);
            }
            request = request
                .header("Content-Type", "application/json")
                .body(bytes);
        }
        let mut response = request.send().await.map_err(|_| Error::Unavailable)?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::CONFLICT => return Err(Error::Conflict),
            s if !s.is_success() => return Err(Error::Unavailable),
            _ => (),
        }
        if response.content_length().is_some_and(|s| s > 1024 * 1024) {
            return Err(Error::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if bytes.len() + chunk.len() > 1024 * 1024 {
                return Err(Error::Unavailable);
            }
            bytes.extend(chunk);
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Error::Unavailable)
    }
}
/// DNS label, never an arbitrary Kubernetes URL or resource selector.
pub(super) fn dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
