//! Customer-owned template rendering over the shared transactional sending client.
use crate::mail::{SmtpMailTransport, SmtpSettings, render_mail};
use customer_identity_application::delivery::{DeliveryUnavailable, MailMessage, MailTransport};
use identity_core_adapters::relay_mail::{RelayClient, RelaySettings};
/// Explicit transport; credentials deliberately have no Debug implementation.
pub enum MailSettings {
    /// Existing SMTP.
    Smtp(SmtpSettings),
    /// Independent transactional service.
    Relay360(RelayMailSettings),
}
/// Operator settings; secret values are never logged or serialized.
#[derive(Clone)]
pub struct RelayMailSettings {
    /// Private sending API origin.
    pub endpoint: String,
    /// Tenant-owned sender identifier.
    pub sender_id: String,
    /// Dedicated tenant service key.
    pub service_key: String,
    /// Trusted hosted UI origin and optional base path.
    pub ui_origin: String,
    /// Explicit local HTTP opt-in.
    pub local: bool,
}
/// Shared client with Customer Identity-owned deterministic rendering.
#[derive(Clone)]
pub struct RelayMailTransport {
    client: RelayClient,
    ui_origin: url::Url,
}
impl RelayMailTransport {
    /// Validates trusted UI and private API settings before starting the worker.
    pub fn new(settings: RelayMailSettings) -> Result<Self, DeliveryUnavailable> {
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
            || ui_origin.query().is_some()
            || ui_origin.fragment().is_some()
            || !(ui_origin.scheme() == "https"
                || (settings.local && loopback && ui_origin.scheme() == "http"))
            || !(ui_origin.path() == "/"
                || crate::signing_config::valid_ui_base_path(ui_origin.path()))
        {
            return Err(DeliveryUnavailable);
        }
        let client = RelayClient::new(RelaySettings {
            endpoint: settings.endpoint,
            sender_id: settings.sender_id,
            service_key: settings.service_key,
            local: settings.local,
        })
        .map_err(|_| DeliveryUnavailable)?;
        Ok(Self { client, ui_origin })
    }
    /// Authenticated read-only probe without mail submission.
    pub async fn check(&self) -> Result<(), DeliveryUnavailable> {
        self.client.check().await.map_err(|_| DeliveryUnavailable)
    }
}
impl MailTransport for RelayMailTransport {
    async fn send(&self, message: MailMessage) -> Result<(), DeliveryUnavailable> {
        let (subject, body) = render_mail(&self.ui_origin, &message)?;
        self.client
            .send(
                &format!("auth360-delivery-{}", message.id.as_uuid()),
                &message.recipient,
                subject,
                &body,
            )
            .await
            .map_err(|_| DeliveryUnavailable)
    }
}
/// Runtime dispatch keeps the application port concrete and transport selection explicit.
#[derive(Clone)]
pub enum ConfiguredMailTransport {
    /// Existing SMTP delivery.
    Smtp(SmtpMailTransport),
    /// Transactional API handoff.
    Relay360(RelayMailTransport),
}
impl ConfiguredMailTransport {
    /// Builds only the selected transport, never a fallback.
    pub fn new(settings: MailSettings) -> Result<Self, DeliveryUnavailable> {
        match settings {
            MailSettings::Smtp(s) => SmtpMailTransport::new(s).map(Self::Smtp),
            MailSettings::Relay360(s) => RelayMailTransport::new(s).map(Self::Relay360),
        }
    }
    /// Checks the selected dependency without sending mail.
    pub async fn check(&self) -> Result<(), DeliveryUnavailable> {
        match self {
            Self::Smtp(s) => s.check().await,
            Self::Relay360(s) => s.check().await,
        }
    }
}
impl MailTransport for ConfiguredMailTransport {
    async fn send(&self, message: MailMessage) -> Result<(), DeliveryUnavailable> {
        match self {
            Self::Smtp(s) => s.send(message).await,
            Self::Relay360(s) => s.send(message).await,
        }
    }
}
