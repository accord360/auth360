//! Minimal HTTP transport and allowlisted request instrumentation.
use crate::telemetry::Measurements;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use customer_identity_application::{Readiness, ReadinessProbe};
use opentelemetry::{
    propagation::{Extractor, TextMapPropagator},
    trace::TraceContextExt,
};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use std::{sync::Arc, time::Instant};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Shares the use case without adding infrastructure to its contract.
struct HttpState<P> {
    /// Injected readiness operation.
    readiness: Readiness<P>,
}
/// Builds only operational routes; no authentication or administration is implied.
pub fn router<P: ReadinessProbe + 'static>(probe: P, measurements: Measurements) -> Router {
    instrument(operational(probe), measurements)
}
/// Builds operational and documentation routes before the composition root adds business routes.
pub fn operational<P: ReadinessProbe + 'static>(probe: P) -> Router {
    Router::new()
        .route(
            "/health/live",
            get(live).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route(
            "/health/ready",
            get(ready::<P>).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .with_state(Arc::new(HttpState {
            readiness: Readiness::new(probe),
        }))
        .merge(crate::docs::router())
}
/// Applies one secret-safe observer after all route families have been composed.
pub fn instrument(router: Router, measurements: Measurements) -> Router {
    router.layer(middleware::from_fn_with_state(measurements, observe))
}
/// Non-cacheable fixed operational response.
fn response(status: StatusCode, value: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(HealthResponse { status: value }),
    )
        .into_response()
}
/// Process liveness never contacts a dependency.
#[utoipa::path(get, path = "/health/live", tag = "Health", operation_id = "getLiveness",
    responses((status = 200, description = "Process is alive", body = HealthResponse,
        example = json!({"status": "alive"}))))]
async fn live() -> Response {
    response(StatusCode::OK, "alive")
}
/// Maps sanitized application results to readiness status.
#[utoipa::path(get, path = "/health/ready", tag = "Health", operation_id = "getReadiness",
    responses((status = 200, description = "Database is ready", body = HealthResponse,
        example = json!({"status": "ready"})),
        (status = 503, description = "Database is unavailable or incompatible", body = HealthResponse,
        example = json!({"status": "unavailable"}))))]
async fn ready<P: ReadinessProbe>(State(state): State<Arc<HttpState<P>>>) -> Response {
    match state.readiness.execute().await {
        Ok(()) => response(StatusCode::OK, "ready"),
        Err(_) => response(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
/// Public operational response, independent of database diagnostics.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct HealthResponse {
    /// Fixed process or dependency status; never includes internal error details.
    #[schema(example = "alive")]
    status: &'static str,
}
/// Extracts only traceparent, deliberately discarding baggage and tracestate.
struct Parent<'a>(&'a axum::http::HeaderMap);
/// Narrow context propagation cannot become a generic header recorder.
impl Extractor for Parent<'_> {
    /// Exposes only the recognized context header.
    fn get(&self, key: &str) -> Option<&str> {
        if key == "traceparent" {
            self.0.get(key)?.to_str().ok()
        } else {
            None
        }
    }
    /// Lists the sole supported propagation header.
    fn keys(&self) -> Vec<&str> {
        vec!["traceparent"]
    }
}
/// Records no raw request values, errors, headers, addresses or SQL.
async fn observe(
    State(measurements): State<Measurements>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().to_string().len() > 8192 {
        return crate::transport::ApiError(StatusCode::URI_TOO_LONG, "uri_too_long")
            .into_response();
    }
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| "unmatched".into());
    let method = match request.method().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    };
    let parent = TraceContextPropagator::new().extract(&Parent(request.headers()));
    let span = tracing::info_span!(
        "http.server",
        otel.kind = "server",
        http.route = route,
        http.request.method = method
    );
    let _ = span.set_parent(parent);
    async move {
        let started=Instant::now();
        let response=tokio::time::timeout(std::time::Duration::from_secs(10), next.run(request)).await.unwrap_or_else(|_| crate::transport::ApiError(StatusCode::SERVICE_UNAVAILABLE,"request_timeout").into_response());
        measurements.request(&route,method,response.status().as_u16(),started.elapsed());
        let context=tracing::Span::current().context();
        let span=context.span(); let sc=span.span_context();
        tracing::info!(trace_id=%sc.trace_id(),span_id=%sc.span_id(),status=response.status().as_u16(),"request completed");
        response
    }.instrument(span).await
}
