//! Bounded best-effort upstream revocation after local authority is already removed.
use crate::{
    business_http::BusinessState,
    vault_store::{BorrowedEnvelope, PRODUCT},
};
use identity_core_adapters::{
    google_calendar::GoogleCalendar,
    vault_envelope::{ConnectionSecretKind, VaultEnvelope},
};
use identity_core_application::vault::{ConnectionProvider, ProviderSecret, VaultContext};
use identity_core_domain::{
    delegation::{ConnectionId, DelegationContext},
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

/// Performs at most one revocation; a durable timestamp spaces retries across replicas.
async fn revoke_one_selected<
    E: identity_core_application::ports::envelope::SecretEnvelope,
    P: ConnectionProvider,
>(
    pool: &PgPool,
    envelope: &E,
    provider: &P,
    deployment: Uuid,
    configured: bool,
) -> Result<bool, identity_core_application::ports::error::DependencyError> {
    use identity_core_application::ports::error::DependencyError as Error;
    // A revocation is idempotent at the provider. This lease never controls token refresh.
    let row:Option<(Uuid,Uuid,Uuid,i64,Vec<u8>)>=sqlx::query_as("UPDATE customer_connection_revocations r SET updated_at=clock_timestamp() WHERE (r.identity_directory_id,r.connection_id,r.generation) IN (SELECT identity_directory_id,connection_id,generation FROM customer_connection_revocations WHERE purge_after>clock_timestamp() AND updated_at<clock_timestamp()-interval '60 seconds' ORDER BY updated_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING r.identity_directory_id,r.connection_id,r.user_id,r.generation,r.credential_ciphertext").fetch_optional(pool).await.map_err(|_|Error::Unavailable)?;
    let Some((directory, connection, owner, generation, cipher)) = row else {
        return Ok(false);
    };
    let context = VaultContext {
        owner: DelegationContext {
            product: PRODUCT,
            deployment,
            owner: IdentityRef::new(
                IdentityId::from_uuid(owner),
                IdentityScope::Application {
                    directory_id: IdentityDirectoryId::from_uuid(directory),
                },
            ),
        },
        connection: ConnectionId::from_uuid(connection),
        generation: generation as u64,
    };
    let raw = VaultEnvelope::new(BorrowedEnvelope(envelope))
        .open(context, ConnectionSecretKind::Refresh, &cipher)
        .await?;
    let token = ProviderSecret::new(String::from_utf8(raw).map_err(|_| Error::InvalidData)?)?;
    let mut outcome = "confirmed";
    if configured {
        let config: Option<String> = sqlx::query_scalar("SELECT provider_configuration FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2 AND generation=$3 AND provider_snapshot")
            .bind(directory).bind(connection).bind(generation).fetch_one(pool).await.map_err(|_|Error::Unavailable)?;
        let config = config
            .map(|value| serde_json::from_str(&value).map_err(|_| Error::InvalidData))
            .transpose()?;
        let transport = identity_core_adapters::oauth_connector::OAuthConnector::new(config)
            .map_err(|_| Error::Unavailable)?;
        if matches!(&transport, identity_core_adapters::oauth_connector::OAuthConnector::Custom(c) if c.revocation_url.is_none())
        {
            outcome = "unsupported";
        } else {
            transport.revoke(&token).await?;
        }
    } else {
        provider.revoke(&token).await?;
    }
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let deleted=sqlx::query("DELETE FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2 AND generation=$3 AND credential_ciphertext=$4").bind(directory).bind(connection).bind(generation).bind(cipher).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if deleted > 0 {
        sqlx::query("UPDATE customer_connections SET upstream_revocation=$5,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND consent_generation=$4 AND status='disconnected'").bind(directory).bind(connection).bind(owner).bind(generation).bind(outcome).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        crate::identity_store::audit(
            &mut tx,
            context.owner.owner.scope(),
            owner,
            if outcome == "confirmed" {
                "connection.upstream_revoked"
            } else {
                "connection.upstream_revocation_unsupported"
            },
            connection,
            generation,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    }
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(true)
}
/// Owns the optional vault worker; shutdown cancels outbound work without restoring authority.
pub struct ConnectionRevocationRuntime {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}
impl ConnectionRevocationRuntime {
    /// Starts only when independent vault custody is configured.
    pub fn start(state: Arc<BusinessState>, pool: PgPool) -> Option<Self> {
        state.vault_custody.as_ref()?;
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {_=&mut stopped=>break,_=tick.tick()=>{}}
                let Some(custody) = state.vault_custody.as_deref() else {
                    break;
                };
                tokio::select! {_=&mut stopped=>break,result=tokio::time::timeout(Duration::from_secs(15),revoke_configured_one(&pool,custody,state.deployment_id))=>{
                    if !matches!(result,Ok(Ok(_))) {tracing::warn!(event="connection_revocation_deferred","upstream revocation remains unconfirmed");}
                }}
            }
        });
        Some(Self { stop, task })
    }
    /// Drains the worker without logging credentials or provider diagnostics.
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// Fixture-injectable revocation uses the same persistent claim and cleanup boundary.
pub async fn revoke_one<
    E: identity_core_application::ports::envelope::SecretEnvelope,
    P: ConnectionProvider,
>(
    pool: &PgPool,
    envelope: &E,
    provider: &P,
    deployment: Uuid,
) -> Result<bool, identity_core_application::ports::error::DependencyError> {
    revoke_one_selected(pool, envelope, provider, deployment, false).await
}

/// Processes one cleanup job using its immutable provider configuration snapshot.
pub async fn revoke_configured_one<
    E: identity_core_application::ports::envelope::SecretEnvelope,
>(
    pool: &PgPool,
    envelope: &E,
    deployment: Uuid,
) -> Result<bool, identity_core_application::ports::error::DependencyError> {
    let provider = GoogleCalendar::new()?;
    revoke_one_selected(pool, envelope, &provider, deployment, true).await
}
