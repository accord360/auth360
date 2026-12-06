//! Authenticated envelope delivery, explicit SMTP and bounded test/local capture.
use crate::challenge_store::ChallengeDelivery;
use customer_identity_application::delivery::{
    DeliverMessage, DeliveryJob, DeliveryUnavailable, MailMessage, MailTransport,
};
use identity_core_application::{ports::envelope::SecretEnvelope, session::token::SessionToken};
use identity_core_domain::identity::IdentityScope;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox,
    transport::smtp::authentication::Credentials,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Decrypts only in memory immediately before the configured delivery operation.
pub struct EncryptedMailDelivery<E, T> {
    /// Explicit custody; no key derivation or fallback occurs here.
    envelope: E,
    /// Explicitly selected outbound transport.
    transport: T,
}
impl<E: SecretEnvelope, T: MailTransport> EncryptedMailDelivery<E, T> {
    /// Injects custody and delivery independently for clean architecture and failure tests.
    pub fn new(envelope: E, transport: T) -> Self {
        Self {
            envelope,
            transport,
        }
    }
    /// Authenticates every persisted ownership field before using decrypted data.
    async fn send(&self, job: &DeliveryJob) -> Result<(), DeliveryUnavailable> {
        let context = job.context;
        if context.record != job.id
            || context.token.purpose != job.purpose.token_purpose()
            || !job.purpose.accepts_scope(context.token.scope)
        {
            return Err(DeliveryUnavailable);
        }
        let cleartext = self
            .envelope
            .open(context, &job.encrypted_payload)
            .await
            .map_err(|_| DeliveryUnavailable)?;
        let payload: ChallengeDelivery =
            serde_json::from_slice(&cleartext).map_err(|_| DeliveryUnavailable)?;
        if payload.purpose != job.purpose.as_str()
            || payload.recipient.len() > 1024
            || payload.token.split_once('.').map(|(id, _)| id)
                != Some(job.id.as_uuid().to_string().as_str())
        {
            return Err(DeliveryUnavailable);
        }
        let token = SessionToken::new(payload.token).map_err(|_| DeliveryUnavailable)?;
        self.transport
            .send(MailMessage {
                id: job.id,
                scope: job.context.token.scope,
                recipient: payload.recipient,
                purpose: job.purpose,
                token,
            })
            .await
    }
}
impl<E: SecretEnvelope, T: MailTransport> DeliverMessage for EncryptedMailDelivery<E, T> {
    /// The total deadline includes custody and delivery, safely below the sixty-second lease.
    async fn deliver(&self, job: &DeliveryJob) -> Result<(), DeliveryUnavailable> {
        tokio::time::timeout(Duration::from_secs(10), self.send(job))
            .await
            .map_err(|_| DeliveryUnavailable)?
    }
}

/// Explicit transport security choice; production always validates TLS certificates.
#[derive(Clone)]
pub enum SmtpSecurity {
    /// Immediate TLS, normally port 465.
    Tls,
    /// Mandatory STARTTLS, normally port 587; never opportunistic.
    StartTls,
    /// Explicit local/test capture endpoint. Only numeric loopback addresses are accepted.
    LocalFixture(SocketAddr),
}
/// Operator-supplied SMTP settings, deliberately without Debug or Serialize.
#[derive(Clone)]
pub struct SmtpSettings {
    /// Configured server DNS name used for TLS certificate validation.
    pub host: String,
    /// Explicit port compatible with the selected security mode.
    pub port: u16,
    /// Chosen transport security.
    pub security: SmtpSecurity,
    /// Optional authentication; credentials are only sent over mandatory TLS.
    pub credentials: Option<(String, String)>,
    /// Validated sender mailbox.
    pub from: String,
    /// Canonical HTTPS hosted-UI origin, or loopback HTTP only for LocalFixture.
    pub ui_origin: String,
}
/// A configured reusable SMTP adapter with no provider errors in public diagnostics.
#[derive(Clone)]
pub struct SmtpMailTransport {
    /// Lettre transport with bounded per-command timeout and no tracing feature.
    transport: AsyncSmtpTransport<Tokio1Executor>,
    /// Parsed operator sender mailbox.
    from: Mailbox,
    /// Validated trusted UI origin; message recipients cannot select destinations.
    ui_origin: url::Url,
}
impl SmtpMailTransport {
    /// Builds a TLS-enforcing transport, allowing plaintext only for explicit loopback fixtures.
    pub fn new(settings: SmtpSettings) -> Result<Self, DeliveryUnavailable> {
        let local = matches!(settings.security, SmtpSecurity::LocalFixture(_));
        let ui_origin = url::Url::parse(&settings.ui_origin).map_err(|_| DeliveryUnavailable)?;
        let loopback = ui_origin.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if ui_origin.host_str().is_none()
            || !ui_origin.username().is_empty()
            || ui_origin.password().is_some()
            || !(ui_origin.path() == "/"
                || crate::signing_config::valid_ui_base_path(ui_origin.path()))
            || ui_origin.query().is_some()
            || ui_origin.fragment().is_some()
            || !(ui_origin.scheme() == "https"
                || (local && loopback && ui_origin.scheme() == "http"))
            || settings.port == 0
        {
            return Err(DeliveryUnavailable);
        }
        let from = settings
            .from
            .parse::<Mailbox>()
            .map_err(|_| DeliveryUnavailable)?;
        let mut builder = match settings.security {
            SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&settings.host)
                .map_err(|_| DeliveryUnavailable)?
                .port(settings.port),
            SmtpSecurity::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&settings.host)
                    .map_err(|_| DeliveryUnavailable)?
                    .port(settings.port)
            }
            SmtpSecurity::LocalFixture(address) => {
                if !address.ip().is_loopback()
                    || address.port() != settings.port
                    || settings.credentials.is_some()
                {
                    return Err(DeliveryUnavailable);
                }
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(address.ip().to_string())
                    .port(address.port())
            }
        }
        .timeout(Some(Duration::from_secs(5)));
        if let Some((username, password)) = settings.credentials {
            if username.is_empty()
                || username.len() > 1024
                || password.is_empty()
                || password.len() > 4096
            {
                return Err(DeliveryUnavailable);
            }
            builder = builder.credentials(Credentials::new(username, password));
        }
        Ok(Self {
            transport: builder.build(),
            from,
            ui_origin,
        })
    }
    /// Tests the configured SMTP connection without transmitting a recipient or message.
    pub async fn check(&self) -> Result<(), DeliveryUnavailable> {
        let healthy =
            tokio::time::timeout(Duration::from_secs(8), self.transport.test_connection())
                .await
                .map_err(|_| DeliveryUnavailable)?
                .map_err(|_| DeliveryUnavailable)?;
        if healthy {
            Ok(())
        } else {
            Err(DeliveryUnavailable)
        }
    }
    /// Builds a plain-text message with a stable Message-ID and a trusted-origin link.
    fn message(&self, message: MailMessage) -> Result<Message, DeliveryUnavailable> {
        let recipient = message
            .recipient
            .parse::<Mailbox>()
            .map_err(|_| DeliveryUnavailable)?;
        let (subject, body) = render_mail(&self.ui_origin, &message)?;
        Message::builder()
            .from(self.from.clone())
            .to(recipient)
            .message_id(Some(format!(
                "<{}@customer-identity.invalid>",
                message.id.as_uuid()
            )))
            .subject(subject)
            .header(lettre::message::header::ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|_| DeliveryUnavailable)
    }
}
/// Deterministic content shared by SMTP and the transactional API; never logs links.
pub(crate) fn render_mail(
    ui_origin: &url::Url,
    message: &MailMessage,
) -> Result<(&'static str, String), DeliveryUnavailable> {
    message
        .recipient
        .parse::<Mailbox>()
        .map_err(|_| DeliveryUnavailable)?;
    let mut link = ui_origin.clone();
    let notice = message.purpose
        == customer_identity_application::delivery::DeliveryPurpose::PasskeySecurityNotice;
    let path = match message.scope {
        IdentityScope::Management => format!("/admin/{}", message.purpose.as_str()),
        IdentityScope::Application { directory_id } => format!(
            "/identity-directories/{}/{}",
            directory_id.as_uuid(),
            if notice {
                "login"
            } else {
                message.purpose.as_str()
            }
        ),
    };
    if !message.purpose.accepts_scope(message.scope) {
        return Err(DeliveryUnavailable);
    }
    link.set_path(&format!(
        "{}{}",
        ui_origin.path().trim_end_matches('/'),
        path
    ));
    let (subject, body) = if notice {
        (
            "Your passkey security settings changed",
            format!(
                "Your Auth360 passkeys or recovery settings changed. If you recovered access, previous passkeys, recovery codes and sessions were revoked. Sign in with your current passkey:\n\n{link}\n\nIf you did not authorize this change, contact the service operator to suspend access. This message cannot grant access or override recovery policy.\n"
            ),
        )
    } else {
        link.query_pairs_mut()
            .append_pair("token", message.token.expose_secret());
        (
            "Complete your identity request",
            format!(
                "Use this single-use link to complete your {} request:\n\n{}\n\nIf you did not request this, ignore this message.\n",
                message.purpose.as_str(),
                link
            ),
        )
    };
    Ok((subject, body))
}
impl MailTransport for SmtpMailTransport {
    /// Imposes a total send timeout in addition to the SMTP command timeout.
    async fn send(&self, message: MailMessage) -> Result<(), DeliveryUnavailable> {
        let message = self.message(message)?;
        tokio::time::timeout(Duration::from_secs(8), self.transport.send(message))
            .await
            .map_err(|_| DeliveryUnavailable)?
            .map_err(|_| DeliveryUnavailable)?;
        Ok(())
    }
}

/// Explicit in-memory local/test capture. Bounded, nonlogging and never an SMTP fallback.
#[derive(Clone, Default)]
pub struct LocalMailCapture {
    /// At most 32 sensitive transient messages; unavailable when full.
    messages: Arc<Mutex<Vec<MailMessage>>>,
}
impl LocalMailCapture {
    /// Explicitly retrieves and removes captured local/test messages, never through a public API.
    pub fn take(&self) -> Result<Vec<MailMessage>, DeliveryUnavailable> {
        Ok(std::mem::take(
            &mut *self.messages.lock().map_err(|_| DeliveryUnavailable)?,
        ))
    }
}
impl MailTransport for LocalMailCapture {
    /// Keeps delivery data only in explicitly selected bounded memory.
    async fn send(&self, message: MailMessage) -> Result<(), DeliveryUnavailable> {
        let mut messages = self.messages.lock().map_err(|_| DeliveryUnavailable)?;
        if messages.len() >= 32 {
            return Err(DeliveryUnavailable);
        }
        messages.push(message);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use customer_identity_application::delivery::DeliveryPurpose;
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
    use uuid::Uuid;

    /// Informational security mail cannot carry a recovery or session capability.
    #[test]
    fn passkey_notice_has_only_a_non_authorizing_login_link() {
        let transport = SmtpMailTransport::new(SmtpSettings {
            host: "localhost".into(),
            port: 2525,
            security: SmtpSecurity::LocalFixture("127.0.0.1:2525".parse().unwrap()),
            credentials: None,
            from: "identity@example.test".into(),
            ui_origin: "https://id.example.test".into(),
        })
        .unwrap();
        let directory = Uuid::new_v4();
        let message = |scope| MailMessage {
            id: IdentityId::from_uuid(Uuid::new_v4()),
            scope,
            recipient: "owner@example.test".into(),
            purpose: DeliveryPurpose::PasskeySecurityNotice,
            token: SessionToken::new("never-send-this-nonce".into()).unwrap(),
        };
        let rendered = String::from_utf8(
            transport
                .message(message(IdentityScope::Application {
                    directory_id: IdentityDirectoryId::from_uuid(directory),
                }))
                .unwrap()
                .formatted(),
        )
        .unwrap()
        .replace("=\r\n", "");
        assert!(!rendered.contains("never-send-this-nonce"));
        assert!(!rendered.contains("?token="));
        assert!(rendered.contains(&format!(
            "https://id.example.test/identity-directories/{directory}/login"
        )));
        assert!(
            transport
                .message(message(IdentityScope::Management))
                .is_err()
        );
    }
}
