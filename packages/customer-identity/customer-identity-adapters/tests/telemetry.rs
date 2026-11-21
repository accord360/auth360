//! Captured telemetry verifies propagation, bounded attributes and secret exclusion.
use axum::{body::Body, http::Request};
use customer_identity_adapters::{http, telemetry::Measurements};
use customer_identity_application::{ReadinessProbe, Unavailable};
use opentelemetry::{metrics::MeterProvider, trace::TracerProvider};
use opentelemetry_sdk::{
    metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider},
    trace::{InMemorySpanExporter, Sampler, SdkTracerProvider},
};
use std::{
    io::Write,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;
use tracing::Instrument;
use tracing_subscriber::prelude::*;

/// A dependency span emitted by a fake outer adapter.
struct Probe;
/// Mimics an instrumented database probe without database I/O.
impl ReadinessProbe for Probe {
    /// Creates the child span and succeeds.
    async fn check(&self) -> Result<(), Unavailable> {
        async { Ok(()) }
            .instrument(tracing::info_span!("customer.database.readiness"))
            .await
    }
}
/// Captured stdout writer used by the structured logging layer.
#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
/// Writes log bytes into a test-owned buffer.
impl Write for Capture {
    /// Appends bytes without interpreting potential secrets.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    /// In-memory writes need no flushing.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
/// Server/child spans retain trace identity, logs correlate and user-controlled values stay out.
#[tokio::test(flavor = "current_thread")]
async fn trace_metrics_and_log_contract() {
    let spans = InMemorySpanExporter::default();
    let traces = SdkTracerProvider::builder()
        .with_sampler(Sampler::AlwaysOn)
        .with_simple_exporter(spans.clone())
        .build();
    let metrics = InMemoryMetricExporter::default();
    let meters = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metrics.clone()).build())
        .build();
    let capture = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = capture.clone();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(traces.tracer("test")))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(move || writer.clone()),
        );
    let _guard = tracing::subscriber::set_default(subscriber);
    let app = http::router(Probe, Measurements::new(meters.meter("test")));
    for (path, parent) in [
        (
            "/health/ready?password=secret-canary",
            "00-11111111111111111111111111111111-2222222222222222-01",
        ),
        ("/secret-canary", "invalid-secret-canary"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("traceparent", parent)
                    .header("tracestate", "secret-canary")
                    .header("baggage", "secret-canary")
                    .header("authorization", "secret-canary")
                    .body(Body::from("secret-canary"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status().is_success() || response.status().as_u16() == 404);
    }
    let operations = Measurements::new(meters.meter("operations"));
    for kind in [
        customer_identity_adapters::telemetry::Operation::Cleanup,
        customer_identity_adapters::telemetry::Operation::Delivery,
        customer_identity_adapters::telemetry::Operation::Provider,
    ] {
        let result: Result<(), &str> = operations
            .observe(kind, async { Err("operation-secret-canary") })
            .await;
        assert!(result.is_err());
    }
    traces.force_flush().unwrap();
    meters.force_flush().unwrap();
    let exported = spans.get_finished_spans().unwrap();
    let server = exported
        .iter()
        .find(|s| s.parent_span_id.to_string() == "2222222222222222")
        .unwrap();
    assert_eq!(
        server.span_context.trace_id().to_string(),
        "11111111111111111111111111111111"
    );
    assert!(
        exported
            .iter()
            .any(|s| s.parent_span_id == server.span_context.span_id())
    );
    assert!(!format!("{exported:?}").contains("secret-canary"));
    let operation_spans: Vec<_> = exported
        .iter()
        .filter(|span| span.name == "customer.operation")
        .collect();
    assert_eq!(operation_spans.len(), 3);
    for span in operation_spans {
        assert!(
            span.attributes
                .iter()
                .any(|attribute| attribute.key.as_str() == "operation"
                    && ["cleanup", "delivery", "provider"]
                        .contains(&attribute.value.as_str().as_ref()))
        );
    }
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("11111111111111111111111111111111"));
    assert!(!logs.contains("secret-canary"));
    let exported_metrics = metrics.get_finished_metrics().unwrap();
    assert!(!exported_metrics.is_empty());
    assert!(!format!("{exported_metrics:?}").contains("secret-canary"));
    traces.shutdown().unwrap();
    meters.shutdown().unwrap();
}

/// Caller-supplied sampling flags cannot override the locally configured sampling ratio.
#[tokio::test(flavor = "current_thread")]
async fn local_zero_sampling_overrides_remote_sampled_flag() {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_sampler(Sampler::TraceIdRatioBased(0.0))
        .with_simple_exporter(exporter.clone())
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
    let _guard = tracing::subscriber::set_default(subscriber);
    let meters = SdkMeterProvider::default();
    let app = http::router(Probe, Measurements::new(meters.meter("test")));
    app.oneshot(
        Request::builder()
            .uri("/health/ready")
            .header(
                "traceparent",
                "00-11111111111111111111111111111111-2222222222222222-01",
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    provider.force_flush().unwrap();
    assert!(exporter.get_finished_spans().unwrap().is_empty());
    provider.shutdown().unwrap();
}
