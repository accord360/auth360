//! Bounded independent Relay360 handoff. Products own recipients, content and durable retries.
use reqwest::{Client, StatusCode, Url, header::HeaderValue, redirect::Policy};
use serde::Deserialize;
use std::time::Duration;
/// Sanitized configuration or dependency failure; contains no upstream details.
#[derive(Debug, thiserror::Error)]
#[error("mail handoff unavailable")]
pub struct RelayUnavailable;
/// Operator settings, deliberately without Debug or Serialize.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySettings {
    pub endpoint: String,
    pub sender_id: String,
    pub service_key: String,
    /// Explicit local Docker HTTP opt-in, never valid for public deployment.
    pub local: bool,
}
/// Reusable private API client; no callback or automatic application retries.
#[derive(Clone)]
pub struct RelayClient {
    client: Client,
    endpoint: Url,
    key: HeaderValue,
    sender_id: String,
}
impl RelayClient {
    /// Requires HTTPS outside local mode and refuses credentials in URLs or redirects.
    pub fn new(settings: RelaySettings) -> Result<Self, RelayUnavailable> {
        let endpoint = Url::parse(&settings.endpoint).map_err(|_| RelayUnavailable)?;
        if endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint.path() != "/"
            || !(endpoint.scheme() == "https" || (settings.local && endpoint.scheme() == "http"))
            || settings.sender_id.is_empty()
            || settings.sender_id.len() > 128
            || !settings
                .sender_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || settings.service_key.is_empty()
            || settings.service_key.len() > 4096
            || !settings.service_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(RelayUnavailable);
        }
        let mut key = HeaderValue::from_str(&format!("Bearer {}", settings.service_key))
            .map_err(|_| RelayUnavailable)?;
        key.set_sensitive(true);
        let client = Client::builder()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| RelayUnavailable)?;
        Ok(Self {
            client,
            endpoint,
            key,
            sender_id: settings.sender_id,
        })
    }
    /// Authenticated read-only probe; never sends a message or reads response contents.
    pub async fn check(&self) -> Result<(), RelayUnavailable> {
        let response = self
            .client
            .get(
                self.endpoint
                    .join("v1/email-templates")
                    .map_err(|_| RelayUnavailable)?,
            )
            .header("Authorization", self.key.clone())
            .send()
            .await
            .map_err(|_| RelayUnavailable)?;
        if response.status() == StatusCode::OK {
            Ok(())
        } else {
            Err(RelayUnavailable)
        }
    }
    /// Acknowledge only a bounded queued receipt. Caller must persist a stable logical key.
    pub async fn send(
        &self,
        key: &str,
        recipient: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), RelayUnavailable> {
        if key.is_empty()
            || key.len() > 128
            || !key.bytes().all(|b| b.is_ascii_graphic())
            || recipient.is_empty()
            || recipient.len() > 1024
            || subject.is_empty()
            || subject.len() > 998
            || body.len() > 128 * 1024
        {
            return Err(RelayUnavailable);
        }
        let payload = serde_json::json!({ "channel":"email", "sender_id":self.sender_id,
            "to":recipient, "purpose":"transactional", "subject":subject, "content":{"type":"text","body":body} });
        let operation = async {
            let mut response = self
                .client
                .post(
                    self.endpoint
                        .join("v1/messages")
                        .map_err(|_| RelayUnavailable)?,
                )
                .header("Authorization", self.key.clone())
                .header("Idempotency-Key", key)
                .json(&payload)
                .send()
                .await
                .map_err(|_| RelayUnavailable)?;
            if response.status() != StatusCode::ACCEPTED
                || response.content_length().is_some_and(|n| n > 4096)
                || response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_none_or(|v| {
                        !v.split(';')
                            .next()
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
                    })
            {
                return Err(RelayUnavailable);
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| RelayUnavailable)? {
                if bytes.len() + chunk.len() > 4096 {
                    return Err(RelayUnavailable);
                }
                bytes.extend_from_slice(&chunk);
            }
            let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|_| RelayUnavailable)?;
            if receipt.message_id.is_empty()
                || receipt.message_id.len() > 128
                || !receipt.message_id.bytes().all(|b| b.is_ascii_graphic())
                || !matches!(receipt.status, ReceiptStatus::Queued)
            {
                return Err(RelayUnavailable);
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(8), operation)
            .await
            .map_err(|_| RelayUnavailable)?
    }
}
#[derive(Deserialize)]
struct Receipt {
    message_id: String,
    status: ReceiptStatus,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReceiptStatus {
    Queued,
}
