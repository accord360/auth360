//! Customer-owned atomic credential refresh fencing and disconnect persistence.
use crate::identity_store::PgIdentityStore;
use identity_core_adapters::vault_envelope::{ConnectionSecretKind, VaultEnvelope};
use identity_core_application::{
    ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        error::DependencyError as Error,
    },
    vault::*,
};
use identity_core_domain::{
    connection::RefreshOutcome,
    identity::{IdentityId, IdentityScope},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Scoped store constructed by trusted product composition; no HTTP credentials exposed.
pub struct PgVaultStore<E> {
    identities: PgIdentityStore,
    envelope: E,
    product: Uuid,
    deployment: Uuid,
}
impl<E: SecretEnvelope> PgVaultStore<E> {
    /// Injects independently configured vault custody and immutable host namespace.
    pub fn new(identities: PgIdentityStore, envelope: E, product: Uuid, deployment: Uuid) -> Self {
        Self {
            identities,
            envelope,
            product,
            deployment,
        }
    }
    /// Reads a usable credential only for trusted executor composition after durable admission.
    pub(crate) async fn access_after_admission(
        &self,
        context: VaultContext,
    ) -> Result<ProviderSecret, Error> {
        let directory = self.directory(context)?;
        let mut tx = self.identities.transaction().await?;
        let encrypted:Vec<u8>=sqlx::query_scalar("SELECT v.access_ciphertext FROM customer_connection_credentials v JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(v.identity_directory_id,v.connection_id,v.user_id) WHERE v.identity_directory_id=$1 AND v.connection_id=$2 AND v.user_id=$3 AND v.generation=$4 AND c.consent_generation=$4 AND c.status='ready' AND v.state='ready' AND v.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))+15")
            .bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(context.generation as i64).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidData)?;
        let bytes = VaultEnvelope::new(BorrowedEnvelope(&self.envelope))
            .open(context, ConnectionSecretKind::Access, &encrypted)
            .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        ProviderSecret::new(String::from_utf8(bytes).map_err(|_| Error::InvalidData)?)
    }
    fn directory(&self, context: VaultContext) -> Result<Uuid, Error> {
        if context.owner.product != self.product
            || context.owner.deployment != self.deployment
            || context.generation == 0
        {
            return Err(Error::InvalidData);
        }
        match context.owner.owner.scope() {
            IdentityScope::Application { directory_id } => Ok(*directory_id.as_uuid()),
            _ => Err(Error::InvalidData),
        }
    }
}
/// Borrowed envelope adapter avoids cloning custody handles or key material.
pub(crate) struct BorrowedEnvelope<'a, E>(pub(crate) &'a E);
impl<E: SecretEnvelope> SecretEnvelope for BorrowedEnvelope<'_, E> {
    async fn seal(&self, c: EnvelopeContext, p: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.seal(c, p).await
    }
    async fn open(&self, c: EnvelopeContext, p: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.open(c, p).await
    }
}
#[derive(sqlx::FromRow)]
struct CredentialRow {
    state: String,
    refresh_fence: i64,
    refresh_ciphertext: Vec<u8>,
    client_id: String,
    secret_ciphertext: Vec<u8>,
    connector_id: Uuid,
    expires_at_seconds: i64,
    now_seconds: i64,
}
async fn evidence(
    tx: &mut Transaction<'_, Postgres>,
    context: VaultContext,
    directory: Uuid,
    action: &str,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO customer_identity_audit(identity_directory_id,id,user_id,action,target_id,revision) VALUES($1,$2,$3,$4,$5,$6)").bind(directory).bind(Uuid::new_v4()).bind(context.owner.owner.id().as_uuid()).bind(action).bind(context.connection.as_uuid()).bind(i64::try_from(context.generation).map_err(|_|Error::InvalidData)?).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
impl<E: SecretEnvelope> VaultStore for PgVaultStore<E> {
    async fn claim_refresh(&self, context: VaultContext) -> Result<RefreshClaim, Error> {
        let directory = self.directory(context)?;
        let mut tx = self.identities.transaction().await?;
        let row:Option<CredentialRow>=sqlx::query_as("SELECT k.state,k.refresh_fence,k.refresh_ciphertext,p.client_id,p.secret_ciphertext,p.id AS connector_id,k.expires_at_seconds,floor(extract(epoch FROM clock_timestamp()))::bigint AS now_seconds FROM customer_connection_credentials k JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(k.identity_directory_id,k.connection_id,k.user_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(c.identity_directory_id,c.connector_id) JOIN identity_directories d ON d.id=c.identity_directory_id JOIN customer_users u ON (u.identity_directory_id,u.id)=(c.identity_directory_id,c.user_id) WHERE k.identity_directory_id=$1 AND k.connection_id=$2 AND k.user_id=$3 AND k.generation=$4 AND c.consent_generation=$4 AND c.status='ready' AND p.enabled AND d.status='active' AND d.allow_agent_delegation AND u.status='active' FOR UPDATE OF k,c").bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(i64::try_from(context.generation).map_err(|_|Error::InvalidData)?).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let Some(row) = row else {
            let state:Option<String>=sqlx::query_scalar("SELECT status FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND consent_generation=$4")
                .bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(i64::try_from(context.generation).map_err(|_|Error::InvalidData)?).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            return Ok(RefreshClaim::Status(match state.as_deref() {
                Some("disconnected") => RefreshStatus::Disconnected,
                Some("reconnect_required") => RefreshStatus::ReconnectRequired,
                Some(_) => RefreshStatus::Disabled,
                None => return Err(Error::InvalidData),
            }));
        };
        if row.state != "ready" {
            return Ok(RefreshClaim::Status(match row.state.as_str() {
                "refreshing" => RefreshStatus::Busy,
                "outcome_unknown" | "reconnect_required" => RefreshStatus::ReconnectRequired,
                _ => RefreshStatus::Disconnected,
            }));
        }
        if row.expires_at_seconds > row.now_seconds + 30 {
            return Ok(RefreshClaim::Status(RefreshStatus::Ready));
        }
        let operation = row.refresh_fence.checked_add(1).ok_or(Error::InvalidData)?;
        let vault = VaultEnvelope::new(BorrowedEnvelope(&self.envelope));
        let refresh = String::from_utf8(
            vault
                .open(
                    context,
                    ConnectionSecretKind::Refresh,
                    &row.refresh_ciphertext,
                )
                .await?,
        )
        .map_err(|_| Error::InvalidData)?;
        let secret = String::from_utf8(
            vault
                .open(
                    connector_context(
                        self.product,
                        self.deployment,
                        context.owner.owner.scope(),
                        row.connector_id,
                    ),
                    ConnectionSecretKind::Connector,
                    &row.secret_ciphertext,
                )
                .await?,
        )
        .map_err(|_| Error::InvalidData)?;
        let request = RefreshRequest {
            client_id: row.client_id,
            client_secret: ProviderSecret::new(secret)?,
            refresh_token: ProviderSecret::new(refresh)?,
        };
        sqlx::query("UPDATE customer_connection_credentials SET state='refreshing',refresh_fence=$3,refresh_started_at=clock_timestamp() WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(context.connection.as_uuid()).bind(operation).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        evidence(&mut tx, context, directory, "connection.refresh_started").await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(RefreshClaim::Claimed(
            RefreshFence {
                context,
                operation: operation as u64,
            },
            request,
        ))
    }
    async fn finish_refresh(
        &self,
        fence: RefreshFence,
        result: RefreshResult,
    ) -> Result<RefreshStatus, Error> {
        let context = fence.context;
        let directory = self.directory(context)?;
        let mut tx = self.identities.transaction().await?;
        let current:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connection_credentials k JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(k.identity_directory_id,k.connection_id,k.user_id) WHERE k.identity_directory_id=$1 AND k.connection_id=$2 AND k.user_id=$3 AND k.generation=$4 AND k.refresh_fence=$5 AND k.state='refreshing' AND c.status='ready' AND c.consent_generation=$4)").bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(i64::try_from(context.generation).map_err(|_|Error::InvalidData)?).bind(i64::try_from(fence.operation).map_err(|_|Error::InvalidData)?).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !current {
            // A late rotated credential is cleanup-only. Never restore an execution credential.
            if let RefreshResult::Credentials(tokens) = result
                && let Some(refresh) = tokens.refresh_token
            {
                let disconnected: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND consent_generation=$4 AND status='disconnected')")
                    .bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(context.generation as i64).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                if disconnected {
                    let cipher = VaultEnvelope::new(BorrowedEnvelope(&self.envelope))
                        .seal(
                            context,
                            ConnectionSecretKind::Refresh,
                            refresh.expose().as_bytes(),
                        )
                        .await?;
                    sqlx::query("INSERT INTO customer_connection_revocations(identity_directory_id,connection_id,user_id,generation,credential_ciphertext,purge_after) VALUES($1,$2,$3,$4,$5,now()+interval '24 hours') ON CONFLICT(identity_directory_id,connection_id,generation) DO UPDATE SET credential_ciphertext=excluded.credential_ciphertext")
                        .bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(context.generation as i64).bind(cipher).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                    sqlx::query("UPDATE customer_connections SET upstream_revocation='pending',revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(context.connection.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                    evidence(
                        &mut tx,
                        context,
                        directory,
                        "connection.late_refresh_discarded",
                    )
                    .await?;
                    tx.commit().await.map_err(|_| Error::Unavailable)?;
                }
            }
            return Err(Error::InvalidData);
        }
        let (state, status) = match result.outcome() {
            RefreshOutcome::Succeeded => ("ready", RefreshStatus::Ready),
            RefreshOutcome::ConfirmedTransientRejection => ("ready", RefreshStatus::RetryLater),
            RefreshOutcome::RateLimited => ("ready", RefreshStatus::RateLimited),
            RefreshOutcome::InvalidCredential => {
                ("reconnect_required", RefreshStatus::ReconnectRequired)
            }
            RefreshOutcome::Uncertain => ("outcome_unknown", RefreshStatus::ReconnectRequired),
        };
        if let RefreshResult::Credentials(tokens) = result {
            if tokens.expires_in == 0 || tokens.expires_in > 86400 {
                return Err(Error::InvalidData);
            }
            let vault = VaultEnvelope::new(BorrowedEnvelope(&self.envelope));
            let access = vault
                .seal(
                    context,
                    ConnectionSecretKind::Access,
                    tokens.access_token.expose().as_bytes(),
                )
                .await?;
            let refresh = match tokens.refresh_token {
                Some(token) => Some(
                    vault
                        .seal(
                            context,
                            ConnectionSecretKind::Refresh,
                            token.expose().as_bytes(),
                        )
                        .await?,
                ),
                None => None,
            };
            sqlx::query("UPDATE customer_connection_credentials SET access_ciphertext=$3,refresh_ciphertext=coalesce($4,refresh_ciphertext),expires_at_seconds=floor(extract(epoch FROM clock_timestamp()))::bigint+$5 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(context.connection.as_uuid()).bind(access).bind(refresh).bind(i64::from(tokens.expires_in)).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        sqlx::query("UPDATE customer_connection_credentials SET state=$3 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(context.connection.as_uuid()).bind(state).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if status == RefreshStatus::ReconnectRequired {
            sqlx::query("UPDATE customer_connections SET status='reconnect_required',revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(context.connection.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        evidence(
            &mut tx,
            context,
            directory,
            match status {
                RefreshStatus::Ready => "connection.refresh_finished",
                RefreshStatus::RetryLater | RefreshStatus::RateLimited => {
                    "connection.refresh_deferred"
                }
                _ => "connection.reconnect_required",
            },
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(status)
    }
    async fn disconnect(&self, context: VaultContext) -> Result<(), Error> {
        let directory = self.directory(context)?;
        let mut tx = self.identities.transaction().await?;
        disconnect_in_transaction(&mut tx, context, directory).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}

/// Stable customer-product namespace, independent of directory and deployment identity.
pub(crate) const PRODUCT: Uuid = Uuid::from_u128(0x617574683336302d637573746f6d6572);
/// Connector credentials belong to the registration, not an arbitrary customer.
pub(crate) fn connector_context(
    product: Uuid,
    deployment: Uuid,
    scope: IdentityScope,
    connector: Uuid,
) -> VaultContext {
    VaultContext {
        owner: identity_core_domain::delegation::DelegationContext {
            product,
            deployment,
            owner: identity_core_domain::identity::IdentityRef::new(
                IdentityId::from_uuid(connector),
                scope,
            ),
        },
        connection: identity_core_domain::delegation::ConnectionId::from_uuid(connector),
        generation: 1,
    }
}

/// Shares disconnect persistence with session-authorized mutations under one security lock.
pub(crate) async fn disconnect_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    context: VaultContext,
    directory: Uuid,
) -> Result<(), Error> {
    let changed=sqlx::query("UPDATE customer_connections SET status='disconnected',upstream_revocation='pending',revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND consent_generation=$4 AND status<>'disconnected'").bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(i64::try_from(context.generation).map_err(|_|Error::InvalidData)?).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if changed == 0 {
        let already:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND consent_generation=$4 AND status='disconnected')")
                .bind(directory).bind(context.connection.as_uuid()).bind(context.owner.owner.id().as_uuid()).bind(i64::try_from(context.generation).map_err(|_|Error::InvalidData)?).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        return if already {
            Ok(())
        } else {
            Err(Error::InvalidData)
        };
    }
    sqlx::query("INSERT INTO customer_connection_revocations(identity_directory_id,connection_id,user_id,generation,credential_ciphertext,purge_after) SELECT identity_directory_id,connection_id,user_id,generation,refresh_ciphertext,now()+interval '24 hours' FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2 ON CONFLICT DO NOTHING").bind(directory).bind(context.connection.as_uuid()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("DELETE FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(context.connection.as_uuid()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id IN (SELECT oauth_grant_id FROM customer_agent_grants WHERE identity_directory_id=$1 AND connection_id=$2 UNION SELECT f.oauth_grant_id FROM customer_agent_oauth_families f JOIN customer_agent_grants g ON (g.identity_directory_id,g.id)=(f.identity_directory_id,f.delegation_id) WHERE g.identity_directory_id=$1 AND g.connection_id=$2)").bind(directory).bind(context.connection.as_uuid()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("UPDATE customer_agent_grants SET revoked=true WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(context.connection.as_uuid()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    evidence(tx, context, directory, "connection.disconnected").await?;
    Ok(())
}
