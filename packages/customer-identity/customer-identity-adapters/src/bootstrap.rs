//! One-time operator bootstrap; no platform identity or application authority is reused.
use crate::config::ConfigError;
use identity_core_adapters::password::Argon2PasswordVerifier;
use identity_core_application::authentication::input::PasswordHash;
use sqlx::PgPool;
use std::io::Read;
use uuid::Uuid;

/// Out-of-band initial administrator inputs; deliberately no Debug implementation.
pub struct BootstrapConfig {
    /// Canonical normalized identifier.
    identifier: String,
    /// Exact supported Argon2 PHC, redacted by its wrapper.
    verifier: PasswordHash,
}
/// Validated config with bounded, mutually exclusive direct/file secret sources.
impl BootstrapConfig {
    /// Requires both inputs together and rejects blank/oversized/conflicting values.
    pub fn parse(get: &impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let identifier = setting(get, "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER")?;
        let verifier = setting(get, "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER")?;
        match (identifier, verifier) {
            (None, None) => Ok(None),
            (Some(identifier), Some(verifier)) => {
                let identifier = identifier.trim().to_lowercase();
                if identifier.is_empty() || identifier.len() > 320 || !identifier.contains('@') {
                    return Err(ConfigError("CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER"));
                }
                let verifier = PasswordHash::new(verifier)
                    .map_err(|_| ConfigError("CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER"))?;
                Ok(Some(Self {
                    identifier,
                    verifier,
                }))
            }
            _ => Err(ConfigError(
                "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER/CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER",
            )),
        }
    }
}
/// Reads at most 4096 bytes and trims only file-ending line breaks, never password bytes.
pub(crate) fn setting(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<Option<String>, ConfigError> {
    let direct = get(key);
    let file = get(&format!("{key}_FILE"));
    match (direct, file) {
        (Some(_), Some(_)) => Err(ConfigError(key)),
        (Some(value), None) if value.len() <= 4096 && !value.is_empty() => Ok(Some(value)),
        (None, Some(path)) => {
            let mut value = String::new();
            std::fs::File::open(path)
                .map_err(|_| ConfigError(key))?
                .take(4097)
                .read_to_string(&mut value)
                .map_err(|_| ConfigError(key))?;
            if value.len() > 4096 {
                return Err(ConfigError(key));
            }
            let value = value.trim_end_matches(['\r', '\n']).to_string();
            if value.is_empty() {
                return Err(ConfigError(key));
            }
            Ok(Some(value))
        }
        (None, None) => Ok(None),
        _ => Err(ConfigError(key)),
    }
}
/// Constructor-injected atomic bootstrap adapter with already validated inputs.
pub struct PostgresAdministratorBootstrap<'a> {
    /// Independent customer persistence pool.
    pub pool: &'a PgPool,
    /// Out-of-band configuration, never a public request DTO.
    pub config: &'a BootstrapConfig,
    /// Shared bounded exact-profile password capability.
    pub passwords: &'a Argon2PasswordVerifier,
}
/// Implements the application-owned one-time installation contract.
impl customer_identity_application::bootstrap::AdministratorBootstrap
    for PostgresAdministratorBootstrap<'_>
{
    /// Commits owner/credential/marker/audit together or returns a sanitized failure.
    async fn initialize_owner(&self) -> Result<(), customer_identity_application::Unavailable> {
        initialize(self.pool, self.config, self.passwords).await
    }
}

/// Serializes bootstrap and commits owner, credential, completion marker and audit.
/// Completed bootstrap never replaces credentials, including with different inputs.
async fn initialize(
    pool: &PgPool,
    config: &BootstrapConfig,
    passwords: &Argon2PasswordVerifier,
) -> Result<(), customer_identity_application::Unavailable> {
    use customer_identity_application::Unavailable;
    passwords
        .validate_hash(&config.verifier)
        .map_err(|_| Unavailable)?;
    let mut tx = pool.begin().await.map_err(|_| Unavailable)?;
    sqlx::query("SELECT pg_advisory_xact_lock(4850184451194605650)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Unavailable)?;
    let done: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_bootstrap WHERE singleton)")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Unavailable)?;
    if done {
        return tx.commit().await.map_err(|_| Unavailable);
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_administrators(id,normalized_identifier,display_name,status,must_rotate_credential) VALUES ($1,$2,'Administrator','active',true)").bind(id).bind(&config.identifier).execute(&mut *tx).await.map_err(|_| Unavailable)?;
    sqlx::query("INSERT INTO customer_administrator_credentials(administrator_id,password_hash,revision) VALUES ($1,$2,1)").bind(id).bind(config.verifier.expose_secret()).execute(&mut *tx).await.map_err(|_| Unavailable)?;
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,deployment_owner) VALUES ($1,$2,true)").bind(Uuid::new_v4()).bind(id).execute(&mut *tx).await.map_err(|_| Unavailable)?;
    sqlx::query("INSERT INTO customer_administration_audit(id,actor_kind,action,target_id,revision) VALUES ($1,'bootstrap','administrator.created',$2,1)").bind(Uuid::new_v4()).bind(id).execute(&mut *tx).await.map_err(|_| Unavailable)?;
    sqlx::query("INSERT INTO customer_bootstrap(singleton,administrator_id) VALUES (true,$1)")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|_| Unavailable)?;
    tx.commit().await.map_err(|_| Unavailable)
}
