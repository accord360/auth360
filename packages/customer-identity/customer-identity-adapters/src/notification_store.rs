//! Encrypted organization/admin notifications share delivery mechanics but retain separate proofs.
use crate::{
    challenge_store::{ChallengeDelivery, PgChallengeStore},
    delivery_store::PgDeliveryQueue,
};
use customer_identity_application::{
    administration::AdministrationError as Error,
    delivery::{DeliveryJob, DeliveryPurpose, DeliveryUnavailable},
};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    opaque_token::{OpaqueTokenProtector, TokenContext, TokenVerifier},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Exact persisted scope/subject/purpose/record binding for notification custody.
pub(crate) fn notification_context(
    scope: IdentityScope,
    subject: IdentityId,
    purpose: DeliveryPurpose,
    id: IdentityId,
) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope,
            subject,
            purpose: purpose.token_purpose(),
        },
        record: id,
    }
}
/// Prepared transient encrypted payload and verifier, never a raw token HTTP response.
pub(crate) struct PreparedNotification {
    /// Purpose-bound storage proof.
    pub verifier: TokenVerifier,
    /// Recoverable recipient/link protected under explicit custody.
    pub payload: Vec<u8>,
}
impl<E: SecretEnvelope> PgChallengeStore<E> {
    /// Generates a proof and seals the link under its exact trusted owning context.
    pub(crate) async fn prepare_notification(
        &self,
        context: EnvelopeContext,
        purpose: DeliveryPurpose,
        recipient: String,
    ) -> Result<PreparedNotification, Error> {
        if !purpose.accepts_scope(context.token.scope)
            || context.token.purpose != purpose.token_purpose()
        {
            return Err(Error::Invalid);
        }
        let secret = self.protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = self.protector.derive(context.token, &secret);
        let payload = serde_json::to_vec(&ChallengeDelivery {
            recipient,
            token: format!("{}.{}", context.record.as_uuid(), secret.expose_secret()),
            purpose: purpose.as_str().into(),
        })
        .map_err(|_| Error::Unavailable)?;
        let payload = self
            .envelope
            .seal(context, &payload)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(PreparedNotification { verifier, payload })
    }
}
/// Inserts a parent-bound notification only after the parent challenge is staged in the transaction.
pub(crate) async fn enqueue(
    tx: &mut Transaction<'_, Postgres>,
    context: EnvelopeContext,
    purpose: DeliveryPurpose,
    payload: Vec<u8>,
    expires: i64,
) -> Result<(), Error> {
    if !purpose.accepts_scope(context.token.scope) {
        return Err(Error::Invalid);
    }
    let (directory, organization, administrator, user) = match context.token.scope {
        IdentityScope::Application { directory_id }
            if purpose == DeliveryPurpose::PasskeySecurityNotice =>
        {
            (
                Some(*directory_id.as_uuid()),
                None,
                None,
                Some(*context.token.subject.as_uuid()),
            )
        }
        IdentityScope::Application { directory_id } => (
            Some(*directory_id.as_uuid()),
            Some(*context.record.as_uuid()),
            None,
            None,
        ),
        IdentityScope::Management => (None, None, Some(*context.token.subject.as_uuid()), None),
    };
    let admin_challenge = administrator.map(|_| *context.record.as_uuid());
    sqlx::query("INSERT INTO customer_notification_outbox(id,identity_directory_id,organization_invitation_id,administrator_challenge_id,administrator_id,purpose,encrypted_payload,available_at_seconds,expires_at_seconds,user_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)").bind(context.record.as_uuid()).bind(directory).bind(organization).bind(admin_challenge).bind(administrator).bind(purpose.as_str()).bind(payload).bind(jiff::Timestamp::now().as_second()).bind(expires).bind(user).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
/// Encrypted queue projection only.
#[derive(sqlx::FromRow)]
struct NotificationRow {
    /// Durable record identity.
    id: Uuid,
    /// None only for management-plane challenges.
    identity_directory_id: Option<Uuid>,
    /// Trusted cryptographic owner.
    subject_id: Uuid,
    /// Allowlisted template.
    purpose: String,
    /// Ciphertext, never diagnostics.
    encrypted_payload: Vec<u8>,
}
impl PgDeliveryQueue {
    /// Bounded purge independent of SMTP availability.
    pub(crate) async fn cleanup_notifications(&self) -> Result<(), DeliveryUnavailable> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let now = jiff::Timestamp::now().as_second();
        sqlx::query("WITH expired AS(SELECT id FROM customer_notification_delivery WHERE status IN ('pending','leased') AND (NOT eligible OR expires_at_seconds<=$1 OR (attempts>=8 AND (status='pending' OR lease_expires_at_seconds<=$1))) ORDER BY id LIMIT 100) UPDATE customer_notification_outbox o SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 FROM expired e WHERE o.id=e.id").bind(now).execute(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        tx.commit().await.map_err(|_| DeliveryUnavailable)?;
        Ok(())
    }
    /// Claims one eligible notification with a fresh fenced lease.
    pub(crate) async fn claim_notification(
        &self,
    ) -> Result<Option<DeliveryJob>, DeliveryUnavailable> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let now = jiff::Timestamp::now().as_second();
        let row:Option<NotificationRow>=sqlx::query_as("SELECT id,identity_directory_id,subject_id,purpose,encrypted_payload FROM customer_notification_delivery WHERE eligible AND expires_at_seconds>$1 AND attempts<8 AND ((status='pending' AND available_at_seconds<=$1) OR (status='leased' AND lease_expires_at_seconds<=$1)) ORDER BY available_at_seconds,id LIMIT 1").bind(now).fetch_optional(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        let Some(row) = row else {
            tx.commit().await.map_err(|_| DeliveryUnavailable)?;
            return Ok(None);
        };
        let purpose = match row.purpose.as_str() {
            "organization_invitation" => DeliveryPurpose::OrganizationInvitation,
            "administrator_invitation" => DeliveryPurpose::AdministratorInvitation,
            "administrator_recovery" => DeliveryPurpose::AdministratorRecovery,
            "passkey_security_notice" => DeliveryPurpose::PasskeySecurityNotice,
            _ => return Err(DeliveryUnavailable),
        };
        let scope = match row.identity_directory_id {
            Some(id) => IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(id),
            },
            None => IdentityScope::Management,
        };
        if !purpose.accepts_scope(scope) {
            return Err(DeliveryUnavailable);
        }
        let lease = Uuid::new_v4();
        sqlx::query("UPDATE customer_notification_outbox SET status='leased',lease_id=$2,lease_expires_at_seconds=$3,attempts=attempts+1,revision=revision+1 WHERE id=$1").bind(row.id).bind(lease).bind(now+60).execute(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        tx.commit().await.map_err(|_| DeliveryUnavailable)?;
        let id = IdentityId::from_uuid(row.id);
        Ok(Some(DeliveryJob {
            context: notification_context(
                scope,
                IdentityId::from_uuid(row.subject_id),
                purpose,
                id,
            ),
            id,
            purpose,
            lease: IdentityId::from_uuid(lease),
            encrypted_payload: row.encrypted_payload,
        }))
    }
    /// Applies delivery acknowledgments only to the current unexpired lease.
    pub(crate) async fn finish_notification(
        &self,
        job: &DeliveryJob,
        delivered: bool,
    ) -> Result<(), DeliveryUnavailable> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let now = jiff::Timestamp::now().as_second();
        let row:Option<(i32,i64,bool)>=sqlx::query_as("SELECT attempts,expires_at_seconds,eligible FROM customer_notification_delivery WHERE id=$1 AND lease_id=$2 AND status='leased' AND lease_expires_at_seconds>$3 AND purpose=$4").bind(job.id.as_uuid()).bind(job.lease.as_uuid()).bind(now).bind(job.purpose.as_str()).fetch_optional(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        if let Some((attempts, expires, eligible)) = row {
            let terminal = delivered || !eligible || expires <= now || attempts >= 8;
            let status = if !eligible || expires <= now || (!delivered && attempts >= 8) {
                "expired"
            } else if delivered {
                "delivered"
            } else {
                "pending"
            };
            let delay = (5_i64 * (1_i64 << attempts.clamp(0, 7))).min(600);
            sqlx::query("UPDATE customer_notification_outbox SET status=$3,encrypted_payload=CASE WHEN $4 THEN NULL ELSE encrypted_payload END,available_at_seconds=$5,lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE id=$1 AND lease_id=$2").bind(job.id.as_uuid()).bind(job.lease.as_uuid()).bind(status).bind(terminal).bind(now+delay).execute(&mut *tx).await.map_err(|_|DeliveryUnavailable)?;
        }
        tx.commit().await.map_err(|_| DeliveryUnavailable)?;
        Ok(())
    }
}
