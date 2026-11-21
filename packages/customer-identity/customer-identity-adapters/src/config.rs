//! Explicit validated process configuration; secret values are never debug formatted.
use sqlx::{ConnectOptions, postgres::PgConnectOptions};
use std::{net::SocketAddr, time::Duration};

/// A sanitized invalid setting diagnostic, never the supplied value.
#[derive(Debug, thiserror::Error)]
#[error("invalid or missing setting: {0}")]
pub struct ConfigError(pub &'static str);

/// Independently configured customer service; intentionally does not implement Debug.
pub struct Config {
    /// Optional explicit passkey RP/origin settings, independent of issuer origin.
    pub passkeys: Option<crate::passkey_config::PasskeyConfig>,
    /// Independent optional connected-service custody.
    pub vault: Option<crate::vault_config::VaultConfig>,
    /// Optional explicit asymmetric signing-key custody.
    pub signing: Option<crate::signing_config::SigningConfig>,
    /// Optional explicit SMTP/challenge/outbox configuration.
    pub delivery: Option<crate::delivery_config::DeliveryConfig>,
    /// Independent optional authentication configuration.
    pub authentication: Option<crate::auth_config::AuthenticationConfig>,
    /// Optional one-time operator bootstrap material.
    pub bootstrap: Option<crate::bootstrap::BootstrapConfig>,
    /// Parsed database settings with statement logging disabled.
    pub database: PgConnectOptions,
    /// Listener address.
    pub bind: SocketAddr,
    /// Maximum pooled database connections.
    pub max_connections: u32,
    /// Acquisition and complete probe timeout.
    pub database_timeout: Duration,
    /// Validated telemetry configuration.
    pub telemetry: TelemetryConfig,
}

/// Export configuration containing no user credentials.
#[derive(Clone)]
pub struct TelemetryConfig {
    /// Optional full trace endpoint; None means no network export.
    pub traces: Option<String>,
    /// Optional independently selected metrics endpoint.
    pub metrics: Option<String>,
    /// Locally controlled trace sampling probability.
    pub ratio: f64,
}

/// Parses a supplied environment snapshot, without global environment mutation in tests.
impl Config {
    /// Validates every recognized setting before any resource is opened.
    pub fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let key = "CUSTOMER_DATABASE_URL";
        let database = get(key)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ConfigError(key))?
            .parse::<PgConnectOptions>()
            .map_err(|_| ConfigError(key))?
            .disable_statement_logging();
        let bind = get("CUSTOMER_BIND_ADDRESS")
            .unwrap_or_else(|| "127.0.0.1:3003".into())
            .parse()
            .map_err(|_| ConfigError("CUSTOMER_BIND_ADDRESS"))?;
        let max_connections = integer(&get, "CUSTOMER_DB_MAX_CONNECTIONS", 10, 100)?;
        let database_timeout =
            Duration::from_secs(integer(&get, "CUSTOMER_DB_TIMEOUT_SECONDS", 5, 30)? as u64);
        let enabled = match get("CUSTOMER_TELEMETRY_ENABLED")
            .as_deref()
            .unwrap_or("false")
        {
            "true" => true,
            "false" => false,
            _ => return Err(ConfigError("CUSTOMER_TELEMETRY_ENABLED")),
        };
        let ratio: f64 = get("CUSTOMER_TRACE_SAMPLE_RATIO")
            .unwrap_or_else(|| "0.1".into())
            .parse()
            .map_err(|_| ConfigError("CUSTOMER_TRACE_SAMPLE_RATIO"))?;
        if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
            return Err(ConfigError("CUSTOMER_TRACE_SAMPLE_RATIO"));
        }
        // The SDK reads these implicitly even with explicit builders. Reject them
        // instead of silently forwarding ambient credentials or changing transport.
        if enabled {
            for key in [
                "OTEL_EXPORTER_OTLP_HEADERS",
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
                "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
                "OTEL_EXPORTER_OTLP_COMPRESSION",
                "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
                "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION",
            ] {
                if get(key).is_some() {
                    return Err(ConfigError(key));
                }
            }
        }
        let (traces, metrics) = if enabled {
            let key = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT";
            let traces = endpoint(get(key).ok_or(ConfigError(key))?, key, "/v1/traces")?;
            let key = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
            let metrics = get(key)
                .map(|v| endpoint(v, key, "/v1/metrics"))
                .transpose()?;
            (Some(traces), metrics)
        } else {
            (None, None)
        };
        let authentication = crate::auth_config::AuthenticationConfig::parse(&get)?;
        let delivery =
            crate::delivery_config::DeliveryConfig::parse(&get, authentication.as_ref())?;
        let vault = crate::vault_config::VaultConfig::parse(&get, authentication.as_ref())?;
        let signing = crate::signing_config::SigningConfig::parse(&get, authentication.as_ref())?;
        let passkeys = crate::passkey_config::PasskeyConfig::parse(&get)?;
        if passkeys.is_some() && (authentication.is_none() || delivery.is_none()) {
            return Err(ConfigError("CUSTOMER_PASSKEY_RP_ID/CUSTOMER_AUTH/DELIVERY"));
        }
        Ok(Self {
            passkeys,
            signing,
            vault,
            delivery,
            bootstrap: crate::bootstrap::BootstrapConfig::parse(&get)?,
            authentication,
            database,
            bind,
            max_connections,
            database_timeout,
            telemetry: TelemetryConfig {
                traces,
                metrics,
                ratio,
            },
        })
    }
}

/// Parses a bounded positive integer with a documented default.
fn integer(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: u32,
    max: u32,
) -> Result<u32, ConfigError> {
    let value = get(key)
        .map(|s| s.parse::<u32>().map_err(|_| ConfigError(key)))
        .transpose()?
        .unwrap_or(default);
    if value == 0 || value > max {
        return Err(ConfigError(key));
    }
    Ok(value)
}

/// Accepts only full OTLP HTTP URLs without credentials, query data or fragments.
fn endpoint(value: String, key: &'static str, suffix: &str) -> Result<String, ConfigError> {
    let url = url::Url::parse(&value).map_err(|_| ConfigError(key))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().ends_with(suffix)
    {
        return Err(ConfigError(key));
    }
    Ok(value)
}
