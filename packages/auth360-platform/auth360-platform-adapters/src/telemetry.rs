//! Optional bounded OTLP/HTTP JSON export of safe platform operations.
use std::{
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;
use uuid::Uuid;

static EXPORT: OnceLock<mpsc::Sender<serde_json::Value>> = OnceLock::new();

/// Validate an operator-controlled collector endpoint without accepting credentials.
pub fn endpoint(value: &str) -> Result<url::Url, &'static str> {
    let url = url::Url::parse(value).map_err(|_| "invalid platform telemetry endpoint")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().ends_with("/v1/traces")
    {
        return Err("invalid platform telemetry endpoint");
    }
    Ok(url)
}

/// Start one bounded, best-effort exporter per process. Disabled by default.
/// Export failures and a full queue drop events; they never fail caller operations.
pub fn initialize(service: &'static str) -> Result<(), &'static str> {
    match std::env::var("AUTH360_PLATFORM_TELEMETRY_ENABLED").as_deref() {
        Err(_) | Ok("false") => return Ok(()),
        Ok("true") => {}
        _ => return Err("invalid platform telemetry setting"),
    }
    let url = endpoint(
        &std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            .map_err(|_| "platform telemetry endpoint required")?,
    )?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "platform telemetry initialization unavailable")?;
    let (sender, mut receiver) = mpsc::channel(64);
    EXPORT
        .set(sender)
        .map_err(|_| "platform telemetry already initialized")?;
    tokio::spawn(async move {
        while let Some(span) = receiver.recv().await {
            let body = serde_json::json!({"resourceSpans":[{
                "resource":{"attributes":[{"key":"service.name","value":{"stringValue":service}}]},
                "scopeSpans":[{"scope":{"name":"auth360.platform"},"spans":[span]}]
            }]});
            // No response body, URL, SDK error or exporter payload is logged.
            let _ = client.post(url.clone()).json(&body).send().await;
        }
    });
    Ok(())
}

/// Emit only a route template or fixed job name, result and duration. Callers must
/// never pass concrete URLs, query strings, identity attributes or credentials.
pub fn record(name: &str, id: Uuid, success: bool, duration: Duration) {
    if let Some(sender) = EXPORT.get() {
        let _ = sender.try_send(span(name, id, success, duration));
    }
}
fn span(name: &str, id: Uuid, success: bool, duration: Duration) -> serde_json::Value {
    let end = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    serde_json::json!({
        "traceId":id.simple().to_string(), "spanId": &Uuid::new_v4().simple().to_string()[..16],
        "name":name, "kind":1,
        "startTimeUnixNano":end.saturating_sub(duration).as_nanos().to_string(),
        "endTimeUnixNano":end.as_nanos().to_string(),
        "status":{"code":if success {1} else {2}}
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoints_reject_credentials_and_query_data() {
        assert!(endpoint("http://collector:4318/v1/traces").is_ok());
        for value in [
            "file:///v1/traces",
            "http://user:secret@collector/v1/traces",
            "http://collector/v1/traces?token=secret",
            "http://collector/v1/traces#secret",
        ] {
            assert!(endpoint(value).is_err());
        }
    }
    #[tokio::test]
    async fn unavailable_collector_cannot_block_producers() {
        let (sender, _receiver) = mpsc::channel(64);
        let payload = span(
            "platform.job",
            Uuid::new_v4(),
            false,
            Duration::from_millis(3),
        );
        for _ in 0..64 {
            sender.try_send(payload.clone()).unwrap();
        }
        assert!(matches!(
            sender.try_send(payload),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        assert!(
            client
                .post(format!("http://{address}/v1/traces"))
                .send()
                .await
                .is_err()
        );
    }
}
