//! Offline-only recovery. Database/operator access is the authority, never platform login.
use crate::{
    administrator_store::admin_audit, bootstrap::setting, config::ConfigError,
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::AdministrationError as Error, administrator::OperatorRecovery,
};
use identity_core_adapters::password::Argon2PasswordVerifier;
use identity_core_application::authentication::input::PasswordHash;
use uuid::Uuid;
/// Explicit bounded secret inputs without Debug or serialization.
pub struct RecoveryConfig {
    /// Existing normalized administrator email.
    identifier: String,
    /// Exact configured Argon2 profile verifier, never a plaintext CLI argument.
    verifier: PasswordHash,
}
impl RecoveryConfig {
    /// Requires deliberate authorization plus direct/file inputs; never falls back to bootstrap.
    pub fn parse(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        if get("CUSTOMER_OPERATOR_RECOVERY_CONFIRM").as_deref() != Some("restore-deployment-owner")
        {
            return Err(ConfigError("CUSTOMER_OPERATOR_RECOVERY_CONFIRM"));
        }
        let identifier = setting(get, "CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER")?
            .ok_or(ConfigError("CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER"))?;
        let identifier = customer_identity_domain::customer::normalize_identifier(&identifier)
            .map_err(|_| ConfigError("CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER"))?;
        let verifier = setting(get, "CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER")?
            .ok_or(ConfigError("CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER"))?;
        let verifier = PasswordHash::new(verifier)
            .map_err(|_| ConfigError("CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER"))?;
        Ok(Self {
            identifier,
            verifier,
        })
    }
    /// Validates crypto policy and invokes the offline capability without exposing secrets.
    pub async fn execute(
        self,
        store: &PgIdentityStore,
        passwords: &Argon2PasswordVerifier,
    ) -> Result<(), Error> {
        passwords
            .validate_hash(&self.verifier)
            .map_err(|_| Error::Invalid)?;
        store.recover_owner(self.identifier, self.verifier).await
    }
}
impl OperatorRecovery for PgIdentityStore {
    async fn recover_owner(&self, identifier: String, password: PasswordHash) -> Result<(), Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let id: Uuid = sqlx::query_scalar(
            "SELECT id FROM customer_administrators WHERE normalized_identifier=$1",
        )
        .bind(identifier)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
        sqlx::query("INSERT INTO customer_administrator_credentials(administrator_id,password_hash,revision) VALUES($1,$2,1) ON CONFLICT(administrator_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,revision=customer_administrator_credentials.revision+1").bind(id).bind(password.expose_secret()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let revision:i64=sqlx::query_scalar("UPDATE customer_administrators SET status='active',must_rotate_credential=true,security_revision=security_revision+1,revision=revision+1 WHERE id=$1 RETURNING revision").bind(id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,deployment_owner) VALUES($1,$2,true) ON CONFLICT(administrator_id,identity_directory_id) DO NOTHING").bind(Uuid::new_v4()).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_administrator_sessions SET revoked=true,revision=revision+1 WHERE administrator_id=$1 AND NOT revoked").bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_administrator_challenges SET consumed=true,revision=revision+1 WHERE administrator_id=$1 AND NOT consumed").bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_notification_outbox SET status='expired',encrypted_payload=NULL,lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE administrator_id=$1 AND status IN ('pending','leased')").bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        admin_audit(&mut tx, None, "operator.owner_recovered", id, revision).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}

/// Composition helper selects the same bounded password profile as the API.
pub async fn execute(config: RecoveryConfig, store: &PgIdentityStore) -> Result<(), Error> {
    let passwords =
        Argon2PasswordVerifier::new(identity_core_adapters::password::Argon2Config::default())
            .await
            .map_err(|_| Error::Unavailable)?;
    config.execute(store, &passwords).await
}
