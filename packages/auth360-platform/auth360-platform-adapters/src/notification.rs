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

/// Explicit relay configured at startup; credential fields never implement Debug.
pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: lettre::message::Mailbox,
}
impl Smtp {
    /// Local capture is permitted only for the Compose backend. Public workers require TLS.
    pub fn from_env(kubernetes: bool) -> Result<Self, Error> {
        Self::parse(&|name| std::env::var(name).ok(), kubernetes)
    }
    fn parse(get: &impl Fn(&str) -> Option<String>, kubernetes: bool) -> Result<Self, Error> {
        let mode = get("AUTH360_PLATFORM_SMTP_SECURITY");
        if mode.is_none()
            && [
                "AUTH360_PLATFORM_SMTP_HOST",
                "AUTH360_PLATFORM_SMTP_PORT",
                "AUTH360_PLATFORM_SMTP_FROM",
                "AUTH360_PLATFORM_SMTP_USERNAME",
                "AUTH360_PLATFORM_SMTP_PASSWORD",
                "AUTH360_PLATFORM_SMTP_USERNAME_FILE",
                "AUTH360_PLATFORM_SMTP_PASSWORD_FILE",
            ]
            .iter()
            .any(|name| get(name).is_some())
        {
            return Err(Error::Invalid);
        }
        let mut builder = match mode.as_deref() {
            None if !kubernetes => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("platform-auth-api")
                    .port(1025)
            }
            Some("tls" | "starttls") => {
                let host = get("AUTH360_PLATFORM_SMTP_HOST").ok_or(Error::Invalid)?;
                let port = get("AUTH360_PLATFORM_SMTP_PORT")
                    .ok_or(Error::Invalid)?
                    .parse::<u16>()
                    .map_err(|_| Error::Invalid)?;
                if host.is_empty() || port == 0 {
                    return Err(Error::Invalid);
                }
                let builder = if mode.as_deref() == Some("tls") {
                    AsyncSmtpTransport::<Tokio1Executor>::relay(&host)
                } else {
                    AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
                }
                .map_err(|_| Error::Invalid)?;
                let username = crate::config::setting_with(get, "AUTH360_PLATFORM_SMTP_USERNAME")
                    .map_err(|_| Error::Invalid)?
                    .ok_or(Error::Invalid)?;
                let password = crate::config::setting_with(get, "AUTH360_PLATFORM_SMTP_PASSWORD")
                    .map_err(|_| Error::Invalid)?
                    .ok_or(Error::Invalid)?;
                builder.port(port).credentials(
                    lettre::transport::smtp::authentication::Credentials::new(username, password),
                )
            }
            _ => return Err(Error::Invalid),
        };
        builder = builder.timeout(Some(std::time::Duration::from_secs(10)));
        let from = get("AUTH360_PLATFORM_SMTP_FROM")
            .unwrap_or_else(|| "Auth360 <platform@auth360.local>".into());
        if kubernetes && from.contains("auth360.local") {
            return Err(Error::Invalid);
        }
        Ok(Self {
            transport: builder.build(),
            from: from.parse().map_err(|_| Error::Invalid)?,
        })
    }
}
/// Deliver one eligible message through the root local mail dependency.
/// Production SMTP configuration is deliberately not inferred from this fixture.
pub async fn deliver_one(pool: &PgPool, envelope: &LocalSecretEnvelope) -> Result<(), Error> {
    let smtp = Smtp::from_env(false)?;
    deliver(pool, envelope, &smtp).await
}
/// Deliver with the worker's startup-validated relay; bounded retry semantics are unchanged.
pub async fn deliver(
    pool: &PgPool,
    envelope: &LocalSecretEnvelope,
    smtp: &Smtp,
) -> Result<(), Error> {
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
            .from(smtp.from.clone())
            .to(mail.recipient.parse().map_err(|_| Error::Unavailable)?)
            .subject(mail.subject)
            .body(mail.body)
            .map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            smtp.transport.send(message),
        )
        .await
        .map_err(|_| Error::Unavailable)?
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn production_requires_complete_tls_without_fixture_fallback() {
        assert!(Smtp::parse(&|_| None, false).is_ok());
        assert!(Smtp::parse(&|_| None, true).is_err());
        let values = std::collections::HashMap::from([
            ("AUTH360_PLATFORM_SMTP_SECURITY", "tls".to_owned()),
            ("AUTH360_PLATFORM_SMTP_HOST", "smtp.example.test".into()),
            ("AUTH360_PLATFORM_SMTP_PORT", "465".into()),
            ("AUTH360_PLATFORM_SMTP_FROM", "identity@example.test".into()),
            ("AUTH360_PLATFORM_SMTP_USERNAME", "fixture-user".into()),
            (
                "AUTH360_PLATFORM_SMTP_PASSWORD",
                "smtp-private-canary".into(),
            ),
        ]);
        assert!(Smtp::parse(&|key| values.get(key).cloned(), true).is_ok());
        for key in values.keys() {
            let mut invalid = values.clone();
            invalid.remove(key);
            assert!(
                Smtp::parse(&|key| invalid.get(key).cloned(), true).is_err(),
                "{key}"
            );
        }
        for mode in ["starttls", "tls"] {
            let mut valid = values.clone();
            valid.insert("AUTH360_PLATFORM_SMTP_SECURITY", mode.into());
            assert!(Smtp::parse(&|key| valid.get(key).cloned(), true).is_ok());
        }
        let mut invalid = values.clone();
        invalid.insert("AUTH360_PLATFORM_SMTP_SECURITY", "local_fixture".into());
        assert!(Smtp::parse(&|key| invalid.get(key).cloned(), true).is_err());
    }
}
