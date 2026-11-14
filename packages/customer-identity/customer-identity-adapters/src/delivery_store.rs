//! Bounded PostgreSQL outbox leasing, fencing, retry and payload purging.
use crate::identity_store::PgIdentityStore;
use customer_identity_application::delivery::{
    DeliveryJob, DeliveryPurpose, DeliveryQueue, DeliveryUnavailable,
};
use customer_identity_domain::challenge::ChallengePurpose;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use uuid::Uuid;

/// Dedicated queue adapter shares security serialization with challenge consumption.
#[derive(Clone)]
pub struct PgDeliveryQueue {
    /// Alternate ready queue priority to prevent sustained invitation traffic starving signup.
    notification_first: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Deployment-owned persistence and transaction locking.
    pub(crate) identities: PgIdentityStore,
}
impl PgDeliveryQueue {
    /// Uses the existing customer store without introducing another database pool.
    pub fn new(identities: PgIdentityStore) -> Self {
        Self {
            identities,
            notification_first: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }
}
/// Raw encrypted projection, never emitted in diagnostics.
#[derive(sqlx::FromRow)]
struct JobRow {
    /// Exact directory owner.
    identity_directory_id: Uuid,
    /// Challenge/delivery identity.
    id: Uuid,
    /// Owning customer.
    user_id: Uuid,
    /// Persisted allowlisted purpose.
    purpose: String,
    /// Encrypted payload only.
    encrypted_payload: Vec<u8>,
}
impl DeliveryQueue for PgDeliveryQueue {
    /// Purging does not require a healthy delivery provider and never removes audit records.
    async fn cleanup(&self) -> Result<(), DeliveryUnavailable> {
        self.cleanup_notifications().await?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| DeliveryUnavailable)?;
        sqlx::query("WITH expired AS (SELECT o.identity_directory_id,o.id FROM customer_delivery_outbox o JOIN customer_user_challenges c ON (c.identity_directory_id,c.id)=(o.identity_directory_id,o.id) JOIN customer_users u ON (u.identity_directory_id,u.id)=(o.identity_directory_id,o.user_id) JOIN identity_directories d ON d.id=o.identity_directory_id WHERE o.status IN ('pending','leased') AND (o.expires_at_seconds<=$1 OR c.expires_at_seconds<=$1 OR c.consumed OR c.security_revision<>u.security_revision OR u.status='suspended' OR d.status<>'active' OR (o.attempts>=8 AND (o.status='pending' OR o.lease_expires_at_seconds<=$1))) ORDER BY o.id LIMIT 100 FOR UPDATE OF o SKIP LOCKED) UPDATE customer_delivery_outbox o SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=o.revision+1 FROM expired e WHERE (o.identity_directory_id,o.id)=(e.identity_directory_id,e.id)").bind(now).execute(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        tx.commit().await.map_err(|_| DeliveryUnavailable)?;
        Ok(())
    }
    /// Purges up to 100 invalid/exhausted payloads and leases at most one valid job.
    async fn claim(&self) -> Result<Option<DeliveryJob>, DeliveryUnavailable> {
        self.cleanup().await?;
        if self
            .notification_first
            .fetch_xor(true, std::sync::atomic::Ordering::Relaxed)
            && let Some(job) = self.claim_notification().await?
        {
            return Ok(Some(job));
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| DeliveryUnavailable)?;

        let row=sqlx::query_as::<_,JobRow>("SELECT o.identity_directory_id,o.id,o.user_id,o.purpose,o.encrypted_payload FROM customer_delivery_outbox o JOIN customer_user_challenges c ON (c.identity_directory_id,c.id)=(o.identity_directory_id,o.id) JOIN customer_users u ON (u.identity_directory_id,u.id)=(o.identity_directory_id,o.user_id) JOIN identity_directories d ON d.id=o.identity_directory_id WHERE ((o.status='pending' AND o.available_at_seconds<=$1) OR (o.status='leased' AND o.lease_expires_at_seconds<=$1)) AND o.expires_at_seconds>$1 AND c.expires_at_seconds>$1 AND NOT c.consumed AND c.security_revision=u.security_revision AND u.status<>'suspended' AND d.status='active' AND o.attempts<8 ORDER BY o.available_at_seconds,o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED").bind(now).fetch_optional(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        let Some(row) = row else {
            tx.commit().await.map_err(|_| DeliveryUnavailable)?;
            return self.claim_notification().await;
        };
        let lease = Uuid::new_v4();
        sqlx::query("UPDATE customer_delivery_outbox SET status='leased',lease_id=$3,lease_expires_at_seconds=$4,attempts=attempts+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(row.identity_directory_id).bind(row.id).bind(lease).bind(now+60).execute(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        let purpose = match row.purpose.as_str() {
            "activation" => ChallengePurpose::Activation,
            "verification" => ChallengePurpose::Verification,
            "recovery" => ChallengePurpose::Recovery,
            "invitation" => ChallengePurpose::Invitation,
            "passkey_signup" => ChallengePurpose::PasskeySignup,
            "passkey_recovery" => ChallengePurpose::PasskeyRecovery,
            _ => return Err(DeliveryUnavailable),
        };
        tx.commit().await.map_err(|_| DeliveryUnavailable)?;
        Ok(Some(DeliveryJob {
            context: crate::challenge_store::challenge_context(
                IdentityDirectoryId::from_uuid(row.identity_directory_id),
                IdentityId::from_uuid(row.user_id),
                purpose,
                IdentityId::from_uuid(row.id),
            ),
            id: IdentityId::from_uuid(row.id),
            purpose: DeliveryPurpose::Customer(purpose),
            lease: IdentityId::from_uuid(lease),
            encrypted_payload: row.encrypted_payload,
        }))
    }
    /// Stale or cancelled acknowledgments cannot overwrite a newer lease or resurrect payloads.
    async fn finish(&self, job: &DeliveryJob, delivered: bool) -> Result<(), DeliveryUnavailable> {
        if !matches!(job.purpose, DeliveryPurpose::Customer(_)) {
            return self.finish_notification(job, delivered).await;
        }
        let identity_core_domain::identity::IdentityScope::Application {
            directory_id: directory,
        } = job.context.token.scope
        else {
            return Err(DeliveryUnavailable);
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| DeliveryUnavailable)?;
        let row:Option<(i32,i64,bool)>=sqlx::query_as("SELECT o.attempts,o.expires_at_seconds,(c.consumed OR c.security_revision<>u.security_revision OR u.status='suspended' OR d.status<>'active') FROM customer_delivery_outbox o JOIN customer_user_challenges c ON (c.identity_directory_id,c.id)=(o.identity_directory_id,o.id) JOIN customer_users u ON (u.identity_directory_id,u.id)=(o.identity_directory_id,o.user_id) JOIN identity_directories d ON d.id=o.identity_directory_id WHERE o.identity_directory_id=$1 AND o.id=$2 AND o.lease_id=$3 AND o.status='leased' AND o.lease_expires_at_seconds>$4").bind(directory.as_uuid()).bind(job.id.as_uuid()).bind(job.lease.as_uuid()).bind(now).fetch_optional(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        if let Some((attempts, expires, invalid)) = row {
            let terminal = delivered || invalid || expires <= now || attempts >= 8;
            let status = if invalid || expires <= now {
                "expired"
            } else if delivered {
                "delivered"
            } else if terminal {
                "expired"
            } else {
                "pending"
            };
            let delay = (5_i64 * (1_i64 << attempts.clamp(0, 7))).min(600);
            sqlx::query("UPDATE customer_delivery_outbox SET status=$4,encrypted_payload=CASE WHEN $5 THEN NULL ELSE encrypted_payload END,available_at_seconds=$6,lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND lease_id=$3").bind(directory.as_uuid()).bind(job.id.as_uuid()).bind(job.lease.as_uuid()).bind(status).bind(terminal).bind(now+delay).execute(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        }
        tx.commit().await.map_err(|_| DeliveryUnavailable)?;
        Ok(())
    }
}
