//! Outer-layer tracing, bounded metric instruments and exporter lifecycle.
use crate::config::TelemetryConfig;
use opentelemetry::{
    KeyValue,
    metrics::{Counter, Histogram, Meter, MeterProvider},
    trace::TracerProvider,
};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource,
    metrics::{PeriodicReader, SdkMeterProvider, Stream},
    trace::{BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracerProvider},
};
use std::time::{Duration, Instant};
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

/// Safe lifecycle failure without raw SDK payloads.
#[derive(Debug, thiserror::Error)]
#[error("telemetry initialization unavailable")]
pub struct TelemetryError;

/// Cloneable instruments with a finite attribute vocabulary.
#[derive(Clone)]
pub struct Measurements {
    /// Bounded worker/provider operation count.
    operations: Counter<u64>,
    /// Bounded worker/provider latency.
    operation_duration: Histogram<f64>,
    /// HTTP request count.
    requests: Counter<u64>,
    /// HTTP latency in seconds.
    request_duration: Histogram<f64>,
    /// Readiness check count.
    probes: Counter<u64>,
    /// Readiness latency in seconds.
    probe_duration: Histogram<f64>,
}
/// Creates and records bounded operational measurements.
impl Measurements {
    /// Builds instruments from an injected meter, including test meters.
    pub fn new(meter: Meter) -> Self {
        Self {
            operations: meter.u64_counter("customer.operations").build(),
            operation_duration: meter
                .f64_histogram("customer.operation.duration")
                .with_unit("s")
                .build(),
            requests: meter.u64_counter("customer.http.requests").build(),
            request_duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .build(),
            probes: meter.u64_counter("customer.readiness.checks").build(),
            probe_duration: meter
                .f64_histogram("customer.readiness.duration")
                .with_unit("s")
                .build(),
        }
    }
    /// Explicit no-export instruments for callers without an operational meter.
    pub fn disabled() -> Self {
        Self::new(
            opentelemetry_sdk::metrics::SdkMeterProvider::default().meter("customer.disabled"),
        )
    }
    /// Observe a finite operation kind without arguments, URLs, IDs or error details.
    pub async fn observe<T, E>(
        &self,
        kind: Operation,
        future: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        use tracing::Instrument;
        let start = Instant::now();
        let result = future
            .instrument(tracing::info_span!(
                "customer.operation",
                operation = kind.label()
            ))
            .await;
        let attributes = [
            KeyValue::new("operation", kind.label()),
            KeyValue::new(
                "outcome",
                if result.is_ok() { "success" } else { "failure" },
            ),
        ];
        self.operations.add(1, &attributes);
        self.operation_duration
            .record(start.elapsed().as_secs_f64(), &attributes);
        result
    }
    /// Records normalized HTTP attributes only.
    pub fn request(&self, route: &str, method: &'static str, status: u16, duration: Duration) {
        let attrs = [
            KeyValue::new("http.route", route.to_string()),
            KeyValue::new("http.request.method", method),
            KeyValue::new("status.class", format!("{}xx", status / 100)),
        ];
        self.requests.add(1, &attrs);
        self.request_duration.record(duration.as_secs_f64(), &attrs);
    }
    /// Records one of two fixed readiness outcomes.
    pub fn readiness(&self, duration: Duration, ready: bool) {
        let attrs = [KeyValue::new(
            "outcome",
            if ready { "ready" } else { "unavailable" },
        )];
        self.probes.add(1, &attrs);
        self.probe_duration.record(duration.as_secs_f64(), &attrs);
    }
}

/// Owns providers rather than hiding them behind process-global provider state.
pub struct Telemetry {
    /// Trace provider and worker lifecycle.
    traces: SdkTracerProvider,
    /// Metric provider and reader lifecycle.
    metrics: SdkMeterProvider,
    /// Instruments shared with adapters.
    pub measurements: Measurements,
}
/// Provider construction and bounded shutdown, called by the composition root.
impl Telemetry {
    /// Builds exporters without dialing them and installs an allowlisted subscriber.
    /// Call outside the async runtime because the OTLP client uses blocking worker threads.
    pub fn initialize(config: &TelemetryConfig) -> Result<Self, TelemetryError> {
        let resource = Resource::builder_empty()
            .with_attributes([
                KeyValue::new("service.name", "customer-identity-api"),
                KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
            ])
            .build();
        let mut traces = SdkTracerProvider::builder()
            .with_resource(resource.clone())
            .with_sampler(Sampler::TraceIdRatioBased(if config.traces.is_some() {
                config.ratio
            } else {
                0.0
            }));
        if let Some(endpoint) = &config.traces {
            let client = reqwest_otel::blocking::Client::builder()
                .timeout(Duration::from_secs(3))
                .no_proxy()
                .redirect(reqwest_otel::redirect::Policy::none())
                .build()
                .map_err(|_| TelemetryError)?;
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_http_client(client)
                .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
                .with_endpoint(endpoint)
                .with_timeout(Duration::from_secs(3))
                .build()
                .map_err(|_| TelemetryError)?;
            traces = traces
                .with_span_processor(batch_processor(crate::export::SafeExporter::new(exporter)));
        }
        let traces = traces.build();
        let mut metrics = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_view(|_| {
                Some(
                    Stream::builder()
                        .with_cardinality_limit(128)
                        .build()
                        .expect("fixed valid metric stream"),
                )
            });
        if let Some(endpoint) = &config.metrics {
            let client = reqwest_otel::blocking::Client::builder()
                .timeout(Duration::from_secs(3))
                .no_proxy()
                .redirect(reqwest_otel::redirect::Policy::none())
                .build()
                .map_err(|_| TelemetryError)?;
            let exporter = opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_http_client(client)
                .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
                .with_endpoint(endpoint)
                .with_timeout(Duration::from_secs(3))
                .build()
                .map_err(|_| TelemetryError)?;
            metrics = metrics.with_reader(
                PeriodicReader::builder(crate::export::SafeExporter::new(exporter))
                    .with_interval(Duration::from_secs(30))
                    .build(),
            );
        }
        let metrics = metrics.build();
        let measurements = Measurements::new(metrics.meter("customer-identity-api"));
        // Third-party diagnostics can include raw endpoints or SQL; never collect them.
        let allowed =
            tracing_subscriber::filter::filter_fn(|m| m.target().starts_with("customer_identity_"));
        let otel =
            tracing_opentelemetry::layer().with_tracer(traces.tracer("customer-identity-api"));
        tracing_subscriber::registry()
            .with(otel.with_filter(allowed.clone()))
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_current_span(false)
                    .with_span_list(false)
                    .with_filter(allowed),
            )
            .try_init()
            .map_err(|_| TelemetryError)?;
        Ok(Self {
            traces,
            metrics,
            measurements,
        })
    }
    /// Drains providers under a shared deadline; exporter failures never become app failures.
    pub fn shutdown(self) {
        let started = Instant::now();
        let _ = self.traces.shutdown_with_timeout(Duration::from_secs(3));
        let _ = self
            .metrics
            .shutdown_with_timeout(Duration::from_secs(3).saturating_sub(started.elapsed()));
    }
}

/// Constructs the shared bounded worker policy for both production and lifecycle tests.
fn batch_processor<E: opentelemetry_sdk::trace::SpanExporter + 'static>(
    exporter: E,
) -> BatchSpanProcessor {
    let config = BatchConfigBuilder::default()
        .with_max_queue_size(2048)
        .with_max_export_batch_size(512)
        .with_scheduled_delay(Duration::from_secs(1))
        .build();
    BatchSpanProcessor::builder(exporter)
        .with_batch_config(config)
        .build()
}

#[cfg(test)]
mod tests {
    //! Deterministic blocked-exporter pressure test for the production queue policy.
    use super::*;
    use opentelemetry::trace::{Span, Tracer};
    use opentelemetry_sdk::{
        error::OTelSdkResult,
        trace::{SpanData, SpanExporter},
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };

    /// Holds the first batch until the test releases the exporter worker.
    #[derive(Debug)]
    struct Blocked {
        /// First-export notification.
        started: mpsc::Sender<()>,
        /// One-time release gate.
        release: Mutex<Option<mpsc::Receiver<()>>>,
        /// Count of actually exported spans.
        count: Arc<AtomicUsize>,
    }
    /// Deliberately blocks export while span production must remain bounded/nonwaiting.
    impl SpanExporter for Blocked {
        /// Waits once, then records subsequent exported batches.
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            if let Some(release) = self.release.lock().unwrap().take() {
                let _ = self.started.send(());
                let _ = release.recv();
            }
            self.count.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        }
    }
    /// Full exporter queues drop spans instead of blocking the request-producing thread.
    #[test]
    fn saturated_export_does_not_block_producers() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let count = Arc::new(AtomicUsize::new(0));
        let provider = SdkTracerProvider::builder()
            .with_span_processor(batch_processor(Blocked {
                started: started_tx,
                release: Mutex::new(Some(release_rx)),
                count: count.clone(),
            }))
            .build();
        let tracer = provider.tracer("queue-test");
        for _ in 0..512 {
            tracer.start("initial").end();
        }
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let producer = std::thread::spawn(move || {
            for _ in 0..10000 {
                tracer.start("bounded").end();
            }
            let _ = done_tx.send(());
        });
        let nonblocking = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        let _ = release_tx.send(());
        producer.join().unwrap();
        assert!(nonblocking);
        provider.force_flush().unwrap();
        provider.shutdown().unwrap();
        assert!(count.load(Ordering::SeqCst) <= 3072);
    }
}

/// Closed telemetry vocabulary: no provider identifiers or unbounded operation names.
#[derive(Clone, Copy)]
pub enum Operation {
    /// Bounded retention pass.
    Cleanup,
    /// Durable delivery maintenance/probe/batch.
    Delivery,
    /// Upstream metadata, token or JWKS request.
    Provider,
}
impl Operation {
    /// Stable low-cardinality instrument attribute.
    fn label(self) -> &'static str {
        match self {
            Self::Cleanup => "cleanup",
            Self::Delivery => "delivery",
            Self::Provider => "provider",
        }
    }
}
