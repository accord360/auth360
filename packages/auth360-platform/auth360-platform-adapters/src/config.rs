//! Required platform configuration, separate from product configuration.
use uuid::Uuid;

/// Startup configuration. Intentionally has no Debug implementation: the URL
/// contains credentials and must never be logged.
pub struct Config {
    /// Platform-only database URL.
    pub database_url: String,
    /// Stable installation identifier provisioned with persistent configuration.
    pub installation_id: Uuid,
    /// Explicit listener (loopback by default).
    pub bind_address: std::net::SocketAddr,
}
impl Config {
    /// Read required inputs without printing their values on failure.
    pub fn from_env() -> Result<Self, &'static str> {
        let database_url = setting("AUTH360_PLATFORM_DATABASE_URL")?
            .ok_or("AUTH360_PLATFORM_DATABASE_URL is required")?;
        if database_url.is_empty() {
            return Err("AUTH360_PLATFORM_DATABASE_URL is required");
        }
        let installation_id = setting("AUTH360_PLATFORM_INSTALLATION_ID")?
            .and_then(|value| Uuid::parse_str(&value).ok())
            .filter(|id| !id.is_nil())
            .ok_or("AUTH360_PLATFORM_INSTALLATION_ID must be a non-nil UUID")?;
        let bind_address = std::env::var("AUTH360_PLATFORM_BIND_ADDRESS")
            .unwrap_or_else(|_| "127.0.0.1:3001".to_owned())
            .parse()
            .map_err(|_| "AUTH360_PLATFORM_BIND_ADDRESS is invalid")?;
        Ok(Self {
            database_url,
            installation_id,
            bind_address,
        })
    }
}

pub(crate) fn setting(name: &str) -> Result<Option<String>, &'static str> {
    setting_with(&|name| std::env::var(name).ok(), name)
}
pub(crate) fn setting_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Result<Option<String>, &'static str> {
    let value = get(name);
    let file = get(&format!("{name}_FILE"));
    match (value, file) {
        (Some(_), Some(_)) => Err("conflicting platform configuration sources"),
        (Some(value), None) => Ok(Some(value)),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map(|s| Some(s.trim().to_owned()))
            .map_err(|_| "platform configuration file unavailable"),
        (None, None) => Ok(None),
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcFile {
    issuer: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}
impl Config {
    /// Load the optional authentication slice only when all independent secrets
    /// and the bootstrap output are present. Partial configuration fails closed.
    pub fn authentication(
        &self,
        pool: sqlx::PgPool,
    ) -> Result<Option<crate::http::StateData>, &'static str> {
        use base64::Engine;
        let oidc = setting("AUTH360_PLATFORM_OIDC")?;
        let verifier = setting("AUTH360_PLATFORM_SESSION_KEY")?;
        let envelope = setting("AUTH360_PLATFORM_ENCRYPTION_KEY")?;
        let bff = setting("AUTH360_PLATFORM_BFF_KEYS")?;
        if oidc.is_none() && verifier.is_none() && envelope.is_none() && bff.is_none() {
            return Ok(None);
        }
        let oidc: OidcFile = serde_json::from_str(&oidc.ok_or("platform OIDC config required")?)
            .map_err(|_| "invalid platform OIDC configuration")?;
        let decode = |value: Option<String>| -> Result<[u8; 32], &'static str> {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value.ok_or("platform key required")?)
                .map_err(|_| "invalid platform key")?
                .try_into()
                .map_err(|_| "invalid platform key")
        };
        let envelope_keys: Vec<[u8; 32]> = envelope
            .ok_or("platform encryption key required")?
            .split(',')
            .map(|value| decode(Some(value.to_owned())))
            .collect::<Result<_, _>>()?;
        let envelope_key = *envelope_keys
            .first()
            .ok_or("platform encryption key required")?;
        let verifier_key = decode(verifier)?;
        if envelope_keys.contains(&verifier_key) {
            return Err("platform encryption and session keys must differ");
        }
        let origin = url::Url::parse(&oidc.redirect_uri)
            .map_err(|_| "invalid platform redirect")?
            .origin()
            .ascii_serialization();
        let mut authentication = crate::authentication::Authentication::new(
            pool.clone(),
            crate::authentication::OidcConfig {
                issuer: oidc.issuer,
                client_id: oidc.client_id,
                client_secret: oidc.client_secret,
                redirect_uri: oidc.redirect_uri,
                internal_origin: std::env::var("AUTH360_ISSUER_INTERNAL_ORIGIN")
                    .map_err(|_| "AUTH360_ISSUER_INTERNAL_ORIGIN required")?,
            },
            self.installation_id,
            &verifier_key,
            &envelope_key,
        )
        .map_err(|_| "invalid platform authentication configuration")?;
        if let Some(origin) = setting("AUTH360_PLATFORM_HOSTED_ORIGIN")? {
            authentication
                .set_hosted_origin(origin)
                .map_err(|_| "invalid hosted login origin")?;
        }
        authentication
            .set_encryption_keys(&envelope_keys)
            .map_err(|_| "invalid platform encryption keyring")?;
        Ok(Some(crate::http::StateData {
            invitations: crate::invitations::Invitations::with_keys(
                pool.clone(),
                &verifier_key,
                &envelope_keys,
                origin,
            )
            .map_err(|_| "invalid platform invitation configuration")?,
            envelope: identity_core_adapters::envelope::LocalSecretEnvelope::with_keys(
                &envelope_keys,
            )
            .map_err(|_| "invalid platform encryption key")?,
            authentication,
            pool,
            bff_keys: bff
                .ok_or("platform BFF key required")?
                .split(',')
                .map(str::to_owned)
                .collect(),
        }))
    }
}

impl Config {
    /// Trusted worker configuration; this is never accepted from HTTP inputs.
    pub fn worker(&self) -> Result<crate::provisioner::Config, &'static str> {
        use base64::Engine;
        let encryption_keys: Vec<[u8; 32]> = setting("AUTH360_PLATFORM_ENCRYPTION_KEY")?
            .ok_or("platform encryption key required")?
            .split(',')
            .map(|value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(value)
                    .map_err(|_| "invalid platform encryption key")?
                    .try_into()
                    .map_err(|_| "invalid platform encryption key")
            })
            .collect::<Result<_, _>>()?;
        Ok(crate::provisioner::Config {
            root: std::env::var("AUTH360_COMPOSE_ROOT")
                .unwrap_or_else(|_| "/workspace".into())
                .into(),
            material: std::env::var("AUTH360_MANAGED_MATERIAL")
                .unwrap_or_else(|_| "/managed-material".into())
                .into(),
            installation: self.installation_id,
            project: if kubernetes()?.is_some() {
                "kubernetes".into()
            } else {
                std::env::var("COMPOSE_PROJECT_NAME")
                    .map_err(|_| "root Compose project required")?
            },
            encryption_keys,
        })
    }
}

impl Config {
    /// Load only non-secret infrastructure admission settings, separately from worker credentials.
    pub async fn provisioning(&self, pool: &sqlx::PgPool) -> Result<(), &'static str> {
        let runtime = match setting("AUTH360_PROVISIONING_CONFIG")? {
            Some(value) => {
                serde_json::from_str(&value).map_err(|_| "invalid provisioning configuration")?
            }
            None => crate::runtime::Runtime {
                backend: "compose".into(),
                ui_origin: "http://localhost:3000".into(),
                api_domain: "localhost".into(),
                profiles: vec![],
            },
        };
        crate::runtime::initialize(pool, &runtime)
            .await
            .map_err(|_| "incompatible provisioning configuration")
    }
}

/// Read bounded trusted Kubernetes templates and mounted profile references.
pub fn kubernetes() -> Result<Option<crate::kubernetes::Config>, &'static str> {
    setting("AUTH360_KUBERNETES_CONFIG")?
        .map(|value| {
            serde_json::from_str(&value).map_err(|_| "invalid Kubernetes worker configuration")
        })
        .transpose()
}
