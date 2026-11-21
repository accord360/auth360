//! Configuration and HTTP contract tests with no network dependencies.
use axum::{body::Body, http::Request};
use customer_identity_adapters::{config::Config, http, telemetry::Measurements};
use customer_identity_application::{Readiness, ReadinessProbe, Unavailable};
use http_body_util::BodyExt;
use opentelemetry::metrics::MeterProvider;
use tower::ServiceExt;

/// A controlled readiness capability, substitutable for PostgreSQL.
#[derive(Clone)]
struct Probe(bool);
/// Implements the same success/failure contract as real persistence.
impl ReadinessProbe for Probe {
    /// Returns the configured safe result.
    async fn check(&self) -> Result<(), Unavailable> {
        if self.0 { Ok(()) } else { Err(Unavailable) }
    }
}
/// Parses an injected setting map and a harmless database placeholder.
fn config(
    values: &[(&str, &str)],
) -> Result<Config, customer_identity_adapters::config::ConfigError> {
    Config::parse(|key| {
        values
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
            .or_else(|| {
                (key == "CUSTOMER_DATABASE_URL")
                    .then(|| "postgres://test:secret-canary@localhost/customer".into())
            })
    })
}
/// Required values, defaults, numeric bounds, endpoint rules and ambient overrides.
#[test]
fn validates_configuration_without_leaking_values() {
    assert!(Config::parse(|_| None).is_err());
    assert!(
        Config::parse(|k| (k == "DATABASE_URL").then(|| "postgres://localhost/old".into()))
            .is_err()
    );
    let defaults = config(&[]).unwrap();
    assert_eq!(defaults.bind.to_string(), "127.0.0.1:3003");
    assert_eq!(defaults.max_connections, 10);
    assert!(defaults.telemetry.traces.is_none());
    for (key, value) in [
        ("CUSTOMER_BIND_ADDRESS", "secret-canary"),
        ("CUSTOMER_DB_MAX_CONNECTIONS", "0"),
        ("CUSTOMER_DB_MAX_CONNECTIONS", "101"),
        ("CUSTOMER_DB_TIMEOUT_SECONDS", "31"),
        ("CUSTOMER_DB_TIMEOUT_SECONDS", "0"),
        ("CUSTOMER_TELEMETRY_ENABLED", "yes"),
        ("CUSTOMER_TRACE_SAMPLE_RATIO", "NaN"),
        ("CUSTOMER_TRACE_SAMPLE_RATIO", "1.1"),
        ("CUSTOMER_TRACE_SAMPLE_RATIO", "-0.1"),
        ("CUSTOMER_DATABASE_URL", "secret-canary"),
    ] {
        let error = config(&[(key, value)]).err().unwrap();
        assert!(!format!("{error:?} {error}").contains("secret-canary"));
    }
    assert!(
        config(&[
            ("CUSTOMER_DB_MAX_CONNECTIONS", "100"),
            ("CUSTOMER_DB_TIMEOUT_SECONDS", "30"),
            ("CUSTOMER_BIND_ADDRESS", "127.0.0.1:0")
        ])
        .is_ok()
    );
    for endpoint in [
        "http://user:secret-canary@localhost/v1/traces",
        "http://localhost/v1/traces?secret-canary",
        "ftp://localhost/v1/traces",
        "http://localhost/wrong",
    ] {
        assert!(
            config(&[
                ("CUSTOMER_TELEMETRY_ENABLED", "true"),
                ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint)
            ])
            .is_err()
        );
    }
    let enabled = [
        ("CUSTOMER_TELEMETRY_ENABLED", "true"),
        (
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://localhost:4318/v1/traces",
        ),
    ];
    assert!(config(&enabled).unwrap().telemetry.metrics.is_none());
    let mut values = enabled.to_vec();
    values.push(("OTEL_EXPORTER_OTLP_HEADERS", "secret-canary"));
    assert!(config(&values).is_err());
}
/// The application use case does not require a framework, runtime contract or database.
#[tokio::test]
async fn application_readiness_is_substitutable() {
    assert_eq!(Readiness::new(Probe(true)).execute().await, Ok(()));
    assert_eq!(
        Readiness::new(Probe(false)).execute().await,
        Err(Unavailable)
    );
}
/// HTTP status, body and caching behavior match the operational contract.
#[tokio::test]
async fn probes_and_unknown_routes() {
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::default();
    for ready in [true, false] {
        let router = http::router(Probe(ready), Measurements::new(provider.meter("test")));
        for (method, path, status, body) in [
            ("GET", "/health/live", 200, Some("alive")),
            (
                "GET",
                "/health/ready",
                if ready { 200 } else { 503 },
                Some(if ready { "ready" } else { "unavailable" }),
            ),
            ("POST", "/health/live", 405, None),
            ("HEAD", "/health/live", 405, None),
            ("GET", "/secret-canary?password=secret-canary", 404, None),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("authorization", "secret-canary")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status);
            if body.is_some() {
                assert_eq!(response.headers()["cache-control"], "no-store");
            }
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert!(!String::from_utf8_lossy(&bytes).contains("secret-canary"));
            if let Some(value) = body {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["status"],
                    value
                );
            }
        }
    }
}

/// Documentation remains usable during dependency failure and describes real routes.
#[tokio::test]
async fn local_scalar_and_openapi_contract() {
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::default();
    let router = http::router(Probe(false), Measurements::new(provider.meter("docs-test")));
    let mut document = None;
    for (path, content_type) in [
        ("/docs", "text/html"),
        ("/docs/scalar.js", "application/javascript"),
        ("/openapi.json", "application/json"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("authorization", "secret-canary")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with(content_type)
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("secret-canary"));
        match path {
            "/docs" => {
                assert!(text.contains("src=\"/docs/scalar.js\""));
                assert!(text.contains("\"url\":\"/openapi.json\""));
                for setting in ["persistAuth", "withDefaultFonts", "telemetry"] {
                    assert!(text.contains(&format!("\"{setting}\":false")));
                }
                assert!(text.contains("\"agent\":{\"disabled\":true}"));
                assert!(!text.contains("https://"));
                assert!(!text.contains("proxyUrl"));
            }
            "/docs/scalar.js" => assert!(bytes.len() > 100_000),
            _ => document = Some(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()),
        }
    }
    let document = document.unwrap();
    assert_eq!(
        document,
        serde_json::to_value(customer_identity_adapters::docs::openapi()).unwrap()
    );
    let paths = document["paths"].as_object().unwrap();
    assert!(paths.contains_key("/v1/admin/auth/login"));
    assert!(paths.contains_key("/v1/admin/identity-directories"));
    assert!(paths.contains_key("/directories/{identity_directory_id}/oauth/token"));
    assert_eq!(document["servers"][0]["url"], "/");
    for path in ["/health/live", "/health/ready"] {
        let operation = &paths[path]["get"];
        assert!(operation["operationId"].is_string());
        let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(schema["$ref"], "#/components/schemas/HealthResponse");
    }
    assert_eq!(
        paths["/health/ready"]["get"]["responses"]["503"]["content"]["application/json"]["example"]
            ["status"],
        "unavailable"
    );
}

/// Bootstrap direct/file conflicts and incomplete pairs fail before startup.
#[test]
fn bootstrap_configuration_is_explicit_and_redacted() {
    use customer_identity_adapters::bootstrap::BootstrapConfig;
    for values in [
        vec![("CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER", "owner@example.test")],
        vec![
            ("CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER", "secret-canary"),
            ("CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER_FILE", "secret-canary"),
        ],
        vec![(
            "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER_FILE",
            "/nonexistent/secret-canary",
        )],
    ] {
        let error = BootstrapConfig::parse(&|key| {
            values
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        })
        .err()
        .unwrap();
        assert!(!format!("{error:?} {error}").contains("secret-canary"));
    }
    assert!(BootstrapConfig::parse(&|_| None).unwrap().is_none());
}

/// Mounted-file input is bounded and supports the usual terminal newline.
#[test]
fn bootstrap_file_inputs_are_bounded() {
    use customer_identity_adapters::bootstrap::BootstrapConfig;
    let path = std::env::temp_dir().join(format!("customer-bootstrap-{}", uuid::Uuid::new_v4()));
    std::fs::write(&path, "test-phc\n").unwrap();
    let parse = || {
        BootstrapConfig::parse(&|key| match key {
            "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER" => Some("owner@example.test".into()),
            "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER_FILE" => {
                Some(path.to_string_lossy().into_owned())
            }
            _ => None,
        })
    };
    // Exact PHC profile validation occurs at startup before persistence.
    assert!(parse().unwrap().is_some());
    std::fs::write(&path, "x".repeat(4097)).unwrap();
    assert!(parse().is_err());
    std::fs::remove_file(path).unwrap();
}

/// Public origins and identity-plane keys are explicit, independent and fail closed.
#[test]
fn authentication_configuration_separates_keys_and_origins() {
    use base64::Engine;
    use customer_identity_adapters::auth_config::AuthenticationConfig;
    let admin = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 32]);
    let user = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([2u8; 32]);
    let parse = |overrides: &[(&str, &str)]| {
        AuthenticationConfig::parse(&|key| {
            overrides
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.to_string())
                .or_else(|| match key {
                    "CUSTOMER_ADMIN_SESSION_KEY" => Some(admin.clone()),
                    "CUSTOMER_USER_SESSION_KEY" => Some(user.clone()),
                    "CUSTOMER_PUBLIC_ORIGIN" => Some("https://identity.example.test".into()),
                    _ => None,
                })
        })
    };
    assert!(parse(&[]).unwrap().is_some());
    assert!(parse(&[("CUSTOMER_USER_SESSION_KEY", &admin)]).is_err());
    assert!(parse(&[("CUSTOMER_ADMIN_SESSION_KEY", "secret-canary")]).is_err());
    assert!(
        parse(&[
            ("CUSTOMER_PUBLIC_ORIGIN", "http://identity.example.test"),
            ("CUSTOMER_ENVIRONMENT", "local")
        ])
        .is_err()
    );
    assert!(
        parse(&[
            ("CUSTOMER_PUBLIC_ORIGIN", "http://127.0.0.1:3003"),
            ("CUSTOMER_ENVIRONMENT", "local")
        ])
        .is_ok()
    );
    for origin in [
        "https://secret-canary@identity.example.test",
        "https://identity.example.test/path",
        "https://identity.example.test?secret-canary",
        "https://identity.example.test#secret-canary",
    ] {
        let error = parse(&[("CUSTOMER_PUBLIC_ORIGIN", origin)]).err().unwrap();
        assert!(!format!("{error:?} {error}").contains("secret-canary"));
    }
}
