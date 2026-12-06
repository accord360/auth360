//! Bounded, at-least-once invitation delivery. No mail bodies enter logs.
use crate::{
    deployments::Error,
    invitations::{Mail, context},
};
use identity_core_adapters::{
    envelope::LocalSecretEnvelope,
    relay_mail::{RelayClient, RelaySettings},
};
use identity_core_application::ports::envelope::SecretEnvelope;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use sqlx::PgPool;
use uuid::Uuid;

/// Explicit relay configured at startup; credential fields never implement Debug.
pub enum MailDelivery {
    /// Existing SMTP configuration retained for compatibility.
    Direct {
        transport: AsyncSmtpTransport<Tokio1Executor>,
        from: lettre::message::Mailbox,
    },
    /// Explicit independently authenticated transactional handoff.
    Relay360(RelayClient),
}
impl MailDelivery {
    /// Local capture is permitted only for the Compose backend. Public workers require TLS.
    pub fn from_env(kubernetes: bool) -> Result<Self, Error> {
        Self::parse(&|name| std::env::var(name).ok(), kubernetes)
    }
    fn parse(get: &impl Fn(&str) -> Option<String>, kubernetes: bool) -> Result<Self, Error> {
        let transport = get("AUTH360_PLATFORM_MAIL_TRANSPORT");
        if !matches!(transport.as_deref(), None | Some("smtp" | "relay360")) {
            return Err(Error::Invalid);
        }
        if transport.as_deref() == Some("relay360") {
            if [
                "SECURITY",
                "HOST",
                "PORT",
                "FROM",
                "USERNAME",
                "PASSWORD",
                "USERNAME_FILE",
                "PASSWORD_FILE",
            ]
            .iter()
            .any(|suffix| get(&format!("AUTH360_PLATFORM_SMTP_{suffix}")).is_some())
            {
                return Err(Error::Invalid);
            }
            let settings = RelaySettings {
                endpoint: get("AUTH360_PLATFORM_RELAY360_ENDPOINT").ok_or(Error::Invalid)?,
                sender_id: get("AUTH360_PLATFORM_RELAY360_SENDER_ID").ok_or(Error::Invalid)?,
                service_key: crate::config::setting_with(
                    get,
                    "AUTH360_PLATFORM_RELAY360_SERVICE_KEY",
                )
                .map_err(|_| Error::Invalid)?
                .ok_or(Error::Invalid)?,
                local: !kubernetes
                    && get("AUTH360_PLATFORM_RELAY360_LOCAL").as_deref() == Some("true"),
            };
            return RelayClient::new(settings)
                .map(Self::Relay360)
                .map_err(|_| Error::Invalid);
        }
        if [
            "ENDPOINT",
            "SENDER_ID",
            "SERVICE_KEY",
            "SERVICE_KEY_FILE",
            "LOCAL",
        ]
        .iter()
        .any(|suffix| get(&format!("AUTH360_PLATFORM_RELAY360_{suffix}")).is_some())
        {
            return Err(Error::Invalid);
        }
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
        Ok(Self::Direct {
            transport: builder.build(),
            from: from.parse().map_err(|_| Error::Invalid)?,
        })
    }
    /// One durable job always reuses its key and decrypted content on ambiguous retry.
    pub(crate) async fn send(&self, id: Uuid, mail: Mail) -> Result<(), Error> {
        match self {
            Self::Relay360(client) => {
                mail.recipient
                    .parse::<lettre::message::Mailbox>()
                    .map_err(|_| Error::Unavailable)?;
                client
                    .send(
                        &format!("auth360-platform-{id}"),
                        &mail.recipient,
                        &mail.subject,
                        &mail.body,
                    )
                    .await
                    .map_err(|_| Error::Unavailable)
            }
            Self::Direct { transport, from } => {
                let message = Message::builder()
                    .from(from.clone())
                    .to(mail.recipient.parse().map_err(|_| Error::Unavailable)?)
                    .message_id(Some(format!("<{id}@auth360-platform.invalid>")))
                    .subject(mail.subject)
                    .body(mail.body)
                    .map_err(|_| Error::Unavailable)?;
                tokio::time::timeout(std::time::Duration::from_secs(15), transport.send(message))
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .map_err(|_| Error::Unavailable)?;
                Ok(())
            }
        }
    }
}
/// Deliver one eligible message through the root local mail dependency.
/// Production SMTP configuration is deliberately not inferred from this fixture.
pub async fn deliver_one(pool: &PgPool, envelope: &LocalSecretEnvelope) -> Result<(), Error> {
    let smtp = MailDelivery::from_env(false)?;
    deliver(pool, envelope, &smtp).await
}
/// Deliver with the worker's startup-validated relay; bounded retry semantics are unchanged.
pub async fn deliver(
    pool: &PgPool,
    envelope: &LocalSecretEnvelope,
    smtp: &MailDelivery,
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
        smtp.send(id, mail).await?;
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
        assert!(MailDelivery::parse(&|_| None, false).is_ok());
        assert!(MailDelivery::parse(&|_| None, true).is_err());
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
        assert!(MailDelivery::parse(&|key| values.get(key).cloned(), true).is_ok());
        for key in values.keys() {
            let mut invalid = values.clone();
            invalid.remove(key);
            assert!(
                MailDelivery::parse(&|key| invalid.get(key).cloned(), true).is_err(),
                "{key}"
            );
        }
        for mode in ["starttls", "tls"] {
            let mut valid = values.clone();
            valid.insert("AUTH360_PLATFORM_SMTP_SECURITY", mode.into());
            assert!(MailDelivery::parse(&|key| valid.get(key).cloned(), true).is_ok());
        }
        let mut invalid = values.clone();
        invalid.insert("AUTH360_PLATFORM_SMTP_SECURITY", "local_fixture".into());
        assert!(MailDelivery::parse(&|key| invalid.get(key).cloned(), true).is_err());
    }
    #[tokio::test]
    async fn relay_platform_invitation_retries_keep_content_and_key() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            routing::post,
        };
        use std::sync::{Arc, Mutex};
        type Requests = Arc<Mutex<Vec<(HeaderMap, serde_json::Value)>>>;
        async fn accept(
            State(requests): State<Requests>,
            headers: HeaderMap,
            Json(body): Json<serde_json::Value>,
        ) -> (StatusCode, Json<serde_json::Value>) {
            let mut requests = requests.lock().unwrap();
            let first = requests.is_empty();
            requests.push((headers, body));
            (
                if first {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::ACCEPTED
                },
                Json(serde_json::json!({"message_id":"original","status":"queued"})),
            )
        }
        let requests = Requests::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/messages", post(accept))
                    .with_state(requests.clone()),
            )
            .into_future(),
        );
        let values = std::collections::HashMap::from([
            ("AUTH360_PLATFORM_MAIL_TRANSPORT", "relay360".to_owned()),
            ("AUTH360_PLATFORM_RELAY360_ENDPOINT", endpoint),
            (
                "AUTH360_PLATFORM_RELAY360_SENDER_ID",
                "identity-email".into(),
            ),
            (
                "AUTH360_PLATFORM_RELAY360_SERVICE_KEY",
                "platform-fixture-key".into(),
            ),
            ("AUTH360_PLATFORM_RELAY360_LOCAL", "true".into()),
        ]);
        let mail = || Mail {
            recipient: "invitee@example.test".into(),
            subject: "Workspace invitation".into(),
            body: "https://platform.example.test/invitation?token=private-canary".into(),
        };
        let transport = MailDelivery::parse(&|k| values.get(k).cloned(), false).unwrap();
        let id = Uuid::new_v4();
        assert!(transport.send(id, mail()).await.is_err());
        transport.send(id, mail()).await.unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].0["idempotency-key"],
            format!("auth360-platform-{id}")
        );
        assert_eq!(
            requests[0].0["idempotency-key"],
            requests[1].0["idempotency-key"]
        );
        assert_eq!(requests[0].1, requests[1].1);
        assert_eq!(requests[0].1["purpose"], "transactional");
        assert_eq!(requests[0].1["content"]["body"], mail().body);
        assert!(MailDelivery::parse(&|k| values.get(k).cloned(), true).is_err());
        let mut conflict = values.clone();
        conflict.insert("AUTH360_PLATFORM_SMTP_HOST", "smtp.example.test".into());
        assert!(MailDelivery::parse(&|k| conflict.get(k).cloned(), false).is_err());
        server.abort();
    }
}
