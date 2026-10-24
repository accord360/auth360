//! Sanitized, rate-limited exporter diagnostics outside the tracing pipeline.
use opentelemetry_sdk::{
    Resource,
    error::{OTelSdkError, OTelSdkResult},
    metrics::{Temporality, data::ResourceMetrics, exporter::PushMetricExporter},
    trace::{SpanData, SpanExporter},
};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// Prevents SDK payloads from reaching logs and reports failure at most once a minute.
#[derive(Debug)]
pub(crate) struct SafeExporter<E> {
    /// Concrete signal exporter.
    inner: E,
    /// Last local failure diagnostic time.
    last_failure: Mutex<Option<Instant>>,
}
/// Shared sanitized error handling for both signals.
impl<E> SafeExporter<E> {
    /// Wraps a concrete exporter without widening application ports.
    pub(crate) fn new(inner: E) -> Self {
        Self {
            inner,
            last_failure: Mutex::new(None),
        }
    }
    /// Reports only a fixed message, never an endpoint or SDK error payload.
    fn outcome(&self, result: OTelSdkResult) -> OTelSdkResult {
        if result.is_ok() {
            return Ok(());
        }
        if let Ok(mut last) = self.last_failure.lock()
            && last.is_none_or(|time| time.elapsed() >= Duration::from_secs(60))
        {
            eprintln!("{{\"level\":\"WARN\",\"message\":\"telemetry export unavailable\"}}");
            *last = Some(Instant::now());
        }
        Err(OTelSdkError::InternalFailure(
            "telemetry export unavailable".into(),
        ))
    }
}
/// Retains the trace export contract while removing underlying error details.
impl<E: SpanExporter> SpanExporter for SafeExporter<E> {
    /// Exports an admitted batch.
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        self.outcome(self.inner.export(batch).await)
    }
    /// Forwards the bounded shutdown request.
    fn shutdown_with_timeout(&mut self, timeout: Duration) -> OTelSdkResult {
        let result = self.inner.shutdown_with_timeout(timeout);
        self.outcome(result)
    }
    /// Forwards flush without exposing error payloads.
    fn force_flush(&mut self) -> OTelSdkResult {
        let result = self.inner.force_flush();
        self.outcome(result)
    }
    /// Preserves the fixed resource identity.
    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}
/// Retains metric export semantics with the same safe diagnostics.
impl<E: PushMetricExporter> PushMetricExporter for SafeExporter<E> {
    /// Exports bounded metric aggregates.
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        self.outcome(self.inner.export(metrics).await)
    }
    /// Flushes the wrapped exporter.
    fn force_flush(&self) -> OTelSdkResult {
        self.outcome(self.inner.force_flush())
    }
    /// Shuts down within the caller's budget.
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.outcome(self.inner.shutdown_with_timeout(timeout))
    }
    /// Preserves aggregation temporality.
    fn temporality(&self) -> Temporality {
        self.inner.temporality()
    }
}
