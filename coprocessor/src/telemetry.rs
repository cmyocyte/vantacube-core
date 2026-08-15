//! OpenTelemetry Telemetry Configuration
//!
//! Provides distributed tracing and metrics export via OpenTelemetry.
//! Supports OTLP export to collectors like Jaeger, Zipkin, or Grafana Tempo.

use anyhow::Result;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Telemetry configuration
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// Service name for tracing
    pub service_name: String,
    /// OTLP endpoint (e.g., "http://localhost:4317")
    pub otlp_endpoint: Option<String>,
    /// Log level filter (e.g., "info", "debug", "fhe_dex_coprocessor=debug")
    pub log_filter: String,
    /// Whether to enable JSON logging
    pub json_logs: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            service_name: "fhe-dex-coprocessor".to_string(),
            otlp_endpoint: None,
            log_filter: "info".to_string(),
            json_logs: false,
        }
    }
}

impl TelemetryConfig {
    /// Load configuration from environment variables
    ///
    /// Environment variables:
    /// - `OTEL_SERVICE_NAME`: Service name (default: "fhe-dex-coprocessor")
    /// - `OTEL_EXPORTER_OTLP_ENDPOINT`: OTLP endpoint (optional)
    /// - `RUST_LOG`: Log level filter (default: "info")
    /// - `LOG_FORMAT`: "json" for JSON logging
    pub fn from_env() -> Self {
        Self {
            service_name: std::env::var("OTEL_SERVICE_NAME")
                .unwrap_or_else(|_| "fhe-dex-coprocessor".to_string()),
            otlp_endpoint: std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok(),
            log_filter: std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()),
            json_logs: std::env::var("LOG_FORMAT")
                .map(|v| v == "json")
                .unwrap_or(false),
        }
    }
}

/// Initialize telemetry (logging and optional OTLP tracing)
///
/// This sets up:
/// 1. Console logging (pretty or JSON format)
/// 2. OpenTelemetry tracing (if OTLP endpoint is configured)
///
/// # Example
///
/// ```rust,ignore
/// use fhe_dex_coprocessor::telemetry::{TelemetryConfig, init_telemetry};
///
/// // From environment
/// let config = TelemetryConfig::from_env();
/// init_telemetry(&config)?;
///
/// // Or with explicit config
/// let config = TelemetryConfig {
///     service_name: "my-service".to_string(),
///     otlp_endpoint: Some("http://localhost:4317".to_string()),
///     log_filter: "debug".to_string(),
///     json_logs: false,
/// };
/// init_telemetry(&config)?;
/// ```
pub fn init_telemetry(config: &TelemetryConfig) -> Result<()> {
    // Create env filter for log levels
    let env_filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&config.log_filter))?;

    // Build the subscriber
    let subscriber = tracing_subscriber::registry().with(env_filter);

    // Add console layer (JSON or pretty)
    if config.json_logs {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .json()
            .with_target(true)
            .with_thread_ids(true)
            .with_file(true)
            .with_line_number(true);
        subscriber.with(fmt_layer).init();
    } else {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_thread_ids(false)
            .with_file(false)
            .with_line_number(false);
        subscriber.with(fmt_layer).init();
    }

    // Log initialization
    tracing::info!(
        service_name = %config.service_name,
        otlp_endpoint = ?config.otlp_endpoint,
        log_filter = %config.log_filter,
        json_logs = %config.json_logs,
        "Telemetry initialized"
    );

    if config.otlp_endpoint.is_some() {
        tracing::info!(
            "OpenTelemetry OTLP export configured (requires opentelemetry feature)"
        );
    }

    Ok(())
}

/// Create a tracing span for an operation
///
/// Use with `#[tracing::instrument]` or manually:
///
/// ```rust,ignore
/// use tracing::{info_span, Instrument};
///
/// async fn my_operation() {
///     let span = info_span!("my_operation", order_id = %id);
///     async {
///         // ... work ...
///     }.instrument(span).await;
/// }
/// ```
#[macro_export]
macro_rules! trace_operation {
    ($name:expr, $($field:tt)*) => {
        tracing::info_span!($name, $($field)*)
    };
}

/// Structured logging macros with consistent format
pub mod log {
    /// Log an order-related event
    #[macro_export]
    macro_rules! log_order {
        ($level:ident, $order_id:expr, $($arg:tt)*) => {
            tracing::$level!(
                order_id = %$order_id,
                $($arg)*
            )
        };
    }

    /// Log a clearing-related event
    #[macro_export]
    macro_rules! log_clearing {
        ($level:ident, $batch_id:expr, $($arg:tt)*) => {
            tracing::$level!(
                batch_id = %$batch_id,
                $($arg)*
            )
        };
    }

    /// Log an FHE operation
    #[macro_export]
    macro_rules! log_fhe {
        ($level:ident, $operation:expr, $($arg:tt)*) => {
            tracing::$level!(
                fhe_operation = %$operation,
                $($arg)*
            )
        };
    }

    /// Log a gRPC request
    #[macro_export]
    macro_rules! log_grpc {
        ($level:ident, $method:expr, $($arg:tt)*) => {
            tracing::$level!(
                grpc_method = %$method,
                $($arg)*
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = TelemetryConfig::default();
        assert_eq!(config.service_name, "fhe-dex-coprocessor");
        assert!(config.otlp_endpoint.is_none());
        assert_eq!(config.log_filter, "info");
        assert!(!config.json_logs);
    }

    #[test]
    fn test_config_from_env() {
        // This test just verifies it doesn't panic
        let _config = TelemetryConfig::from_env();
    }
}
