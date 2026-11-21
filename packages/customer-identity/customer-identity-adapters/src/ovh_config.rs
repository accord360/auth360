//! Explicit, secret-bearing OVH profile inputs; never Debug or Serialize.
use crate::config::ConfigError;
use identity_core_adapters::ovh_kms::OvhHttp;
use std::{io::Read, path::PathBuf};
use uuid::Uuid;

/// Dedicated profile identity shared by its independent signing and vault keys.
pub struct OvhConfig {
    /// Validated regional data-plane origin.
    pub endpoint: String,
    /// Immutable KMS domain.
    pub domain: Uuid,
    certificate: PathBuf,
    private_key: PathBuf,
}
impl OvhConfig {
    /// Parse paths without reading credentials during configuration validation.
    pub fn parse(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let endpoint = get("CUSTOMER_OVH_KMS_ENDPOINT")
            .filter(|v| OvhHttp::endpoint(v).is_ok())
            .ok_or(ConfigError("CUSTOMER_OVH_KMS_ENDPOINT"))?;
        let domain = key(get("CUSTOMER_OVH_KMS_DOMAIN"), "CUSTOMER_OVH_KMS_DOMAIN")?;
        let path = |name| {
            get(name)
                .filter(|v| v.len() <= 4096 && std::path::Path::new(v).is_absolute())
                .map(PathBuf::from)
                .ok_or(ConfigError(name))
        };
        Ok(Self {
            endpoint,
            domain,
            certificate: path("CUSTOMER_OVH_KMS_CERTIFICATE_FILE")?,
            private_key: path("CUSTOMER_OVH_KMS_PRIVATE_KEY_FILE")?,
        })
    }
    /// Read bounded mounted PEM files; errors reveal neither paths nor credentials.
    pub fn connect(
        &self,
    ) -> Result<OvhHttp, identity_core_application::ports::error::DependencyError> {
        use identity_core_application::ports::error::DependencyError;
        let read = |path: &PathBuf| -> Result<Vec<u8>, DependencyError> {
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .map_err(|_| DependencyError::Unavailable)?
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| DependencyError::Unavailable)?;
            if bytes.is_empty() || bytes.len() > 65536 {
                return Err(DependencyError::Unavailable);
            }
            Ok(bytes)
        };
        OvhHttp::connect(
            &self.endpoint,
            self.domain,
            &read(&self.certificate)?,
            &read(&self.private_key)?,
        )
    }
}
/// Canonical immutable references only, excluding aliases and nil UUIDs.
pub(crate) fn key(value: Option<String>, name: &'static str) -> Result<Uuid, ConfigError> {
    value
        .and_then(|v| {
            Uuid::parse_str(&v)
                .ok()
                .filter(|id| !id.is_nil() && id.to_string() == v)
        })
        .ok_or(ConfigError(name))
}
/// Detect orphaned or mixed OVH settings rather than silently ignoring them.
pub(crate) fn present(get: &impl Fn(&str) -> Option<String>) -> bool {
    [
        "CUSTOMER_OVH_KMS_ENDPOINT",
        "CUSTOMER_OVH_KMS_DOMAIN",
        "CUSTOMER_OVH_KMS_CERTIFICATE_FILE",
        "CUSTOMER_OVH_KMS_PRIVATE_KEY_FILE",
        "CUSTOMER_OVH_KMS_WRAPPING_KEY",
        "CUSTOMER_OVH_KMS_SIGNING_KEYS",
        "CUSTOMER_OVH_VAULT_WRAPPING_KEY",
    ]
    .iter()
    .any(|k| get(k).is_some())
}

/// Preserve adopted OVH/public identity across restarts; no proxy or new config can migrate data.
pub async fn pin(pool: &sqlx::PgPool, config: &crate::config::Config) -> Result<(), ConfigError> {
    use crate::{signing_config::SigningConfig, vault_config::VaultConfig};
    let error = || ConfigError("persisted remote runtime identity mismatch");
    let identity = if let Some(SigningConfig::Ovh {
        profile,
        wrapping_key,
        ui_origin,
        ..
    }) = &config.signing
    {
        let vault = match &config.vault {
            Some(VaultConfig::Ovh {
                profile,
                wrapping_key,
            }) => Some(
                serde_json::json!({"endpoint":profile.endpoint,"domain":profile.domain,"wrapping_key":wrapping_key}),
            ),
            None => None,
            _ => return Err(error()),
        };
        Some(
            serde_json::json!({"public_origin":config.authentication.as_ref().ok_or_else(error)?.public_origin,"ui_origin":ui_origin,"endpoint":profile.endpoint,"domain":profile.domain,"wrapping_key":wrapping_key,"vault":vault}),
        )
    } else {
        None
    };
    let mut tx = pool.begin().await.map_err(|_| error())?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(crate::identity_store::SECURITY_LOCK)
        .execute(&mut *tx)
        .await
        .map_err(|_| error())?;
    let prior: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT identity FROM customer_remote_runtime_identity WHERE singleton")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| error())?;
    match (prior, identity) {
        (Some(prior), Some(identity)) if prior == identity => (),
        (None, Some(identity)) => {
            let origin = config
                .authentication
                .as_ref()
                .ok_or_else(error)?
                .public_origin
                .clone();
            let foreign:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_signing_keys WHERE backend<>'ovh_kms') OR EXISTS(SELECT 1 FROM identity_directories WHERE issuer<>$1||'/directories/'||id)").bind(origin).fetch_one(&mut *tx).await.map_err(|_|error())?;
            if foreign {
                return Err(error());
            }
            sqlx::query(
                "INSERT INTO customer_remote_runtime_identity(singleton,identity) VALUES(true,$1)",
            )
            .bind(identity)
            .execute(&mut *tx)
            .await
            .map_err(|_| error())?;
        }
        (None, None) => (),
        _ => return Err(error()),
    }
    tx.commit().await.map_err(|_| error())
}
