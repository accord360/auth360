//! Bounded, at-least-once invitation delivery. No mail bodies enter logs.
use crate::{
    deployments::Error,
    invitations::{Mail, context},
};
use identity_core_adapters::envelope::LocalSecretEnvelope;
use identity_core_application::ports::envelope::SecretEnvelope;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use sqlx::PgPool;
use uuid::Uuid;

/// Deliver one eligible message through the root local mail dependency.
/// Production SMTP configuration is deliberately not inferred from this fixture.
pub async fn deliver_one(pool: &PgPool, envelope: &LocalSecretEnvelope) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    type Row = (Uuid, Uuid, Vec<u8>, bool, i32);
    let row:Option<Row>=sqlx::query_as("SELECT o.id,o.workspace_id,o.protected_payload,(i.expires_at>now() AND i.revoked_at IS NULL AND i.consumed_by IS NULL),o.attempts FROM platform_notification_outbox o JOIN platform_invitations i ON (i.workspace_id,i.id)=(o.workspace_id,o.invitation_id) WHERE (o.status='pending' OR (o.status='leased' AND o.lease_until<now())) AND o.available_at<=now() ORDER BY o.available_at,o.id FOR UPDATE OF o SKIP LOCKED LIMIT 1").fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let Some((id, workspace, encrypted, eligible, attempts)) = row else {
        return Ok(());
    };
    if !eligible {
        sqlx::query("UPDATE platform_notification_outbox SET status='expired',protected_payload=NULL,lease_id=NULL,lease_until=NULL,updated_at=now() WHERE id=$1").bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        return Ok(());
    }
    let lease = Uuid::new_v4();
    sqlx::query("UPDATE platform_notification_outbox SET status='leased',lease_id=$2,lease_until=now()+interval '30 seconds',attempts=attempts+1,updated_at=now() WHERE id=$1").bind(id).bind(lease).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    let delivery = async {
        let mail: Mail = serde_json::from_slice(
            &envelope
                .open(context(workspace, id), &encrypted)
                .await
                .map_err(|_| Error::Unavailable)?,
        )
        .map_err(|_| Error::Unavailable)?;
        let message = Message::builder()
            .from(
                "Auth360 <platform@auth360.local>"
                    .parse()
                    .map_err(|_| Error::Unavailable)?,
            )
            .to(mail.recipient.parse().map_err(|_| Error::Unavailable)?)
            .subject(mail.subject)
            .body(mail.body)
            .map_err(|_| Error::Unavailable)?;
        let transport =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("platform-auth-api")
                .port(1025)
                .timeout(Some(std::time::Duration::from_secs(10)))
                .build();
        transport
            .send(message)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok::<_, Error>(())
    }
    .await;
    if delivery.is_ok() {
        sqlx::query("UPDATE platform_notification_outbox SET status='delivered',protected_payload=NULL,lease_id=NULL,lease_until=NULL,updated_at=now() WHERE id=$1 AND lease_id=$2 AND lease_until>now()").bind(id).bind(lease).execute(pool).await.map_err(|_|Error::Unavailable)?;
    } else {
        // Retry at most once per five minutes after bounded exponential backoff;
        // invitation expiry ultimately purges undeliverable payloads.
        let delay = 5_i32
            .saturating_mul(2_i32.saturating_pow(attempts.min(6) as u32))
            .min(300);
        sqlx::query("UPDATE platform_notification_outbox SET status='pending',lease_id=NULL,lease_until=NULL,available_at=now()+make_interval(secs=>$3),updated_at=now() WHERE id=$1 AND lease_id=$2").bind(id).bind(lease).bind(f64::from(delay)).execute(pool).await.map_err(|_|Error::Unavailable)?;
    }
    delivery
}
