// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

#[cfg(feature = "logs-http")]
use opentelemetry_otlp::WithHttpConfig;
#[cfg(feature = "logs-grpc")]
use opentelemetry_otlp::WithTonicConfig;
#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
use opentelemetry_otlp::{LogExporter, WithExportConfig};
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::Resource;

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
use crate::configuration::OtlpProtocol;
#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
use crate::core::configuration::otlp::{OtlpSignalConfig, Signal};
use crate::core::configuration::Config;
use crate::dd_warn;
#[cfg(feature = "logs-grpc")]
use crate::otlp_utils::grpc_metadata;
#[cfg(feature = "logs-http")]
use crate::otlp_utils::http_headers;
#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
use crate::otlp_utils::{build_otel_resource, is_unsupported_protocol};
#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
use crate::telemetry_logs_exporter::TelemetryTrackingLogExporter;

/// Creates a logger provider with the given configuration.
///
/// Returns a no-op logger provider if logs are disabled or if initialization fails.
/// Errors are logged but not returned to ensure logs functionality is always available.
#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub fn create_logger_provider(
    config: Arc<Config>,
    resource: Option<Resource>,
) -> SdkLoggerProvider {
    if !config.logs_otel_enabled() {
        return SdkLoggerProvider::builder().build();
    }

    let otlp = config.otlp_signal_config(Signal::Logs);
    if !otlp.enabled {
        dd_warn!(
            "OTEL_LOGS_EXPORTER is set to '{}', which does not include 'otlp'. Logs will not be exported.",
            config.otel_logs_exporter()
        );
        return SdkLoggerProvider::builder().build();
    }

    let protocol = otlp.protocol;

    if is_unsupported_protocol(protocol) {
        dd_warn!("UNSUPPORTED PROTOCOL: HTTP/JSON protocol is not natively supported by opentelemetry-otlp. Logs will not be exported. Use 'grpc' or 'http/protobuf' instead.");
        return SdkLoggerProvider::builder().build();
    }

    #[cfg(not(feature = "logs-grpc"))]
    if matches!(protocol, OtlpProtocol::Grpc) {
        dd_warn!("FEATURE MISMATCH: Protocol 'grpc' configured but 'logs-grpc' feature is not enabled. Logs will not be exported. Enable 'logs-grpc' in Cargo.toml or set OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf.");
        return SdkLoggerProvider::builder().build();
    }

    #[cfg(not(feature = "logs-http"))]
    if matches!(protocol, OtlpProtocol::HttpProtobuf) {
        dd_warn!("FEATURE MISMATCH: Protocol 'http/protobuf' configured but 'logs-http' feature is not enabled. Logs will not be exported. Enable 'logs-http' in Cargo.toml or set OTEL_EXPORTER_OTLP_PROTOCOL=grpc.");
        return SdkLoggerProvider::builder().build();
    }

    let exporter = match build_logs_exporter(&otlp) {
        Ok(exporter) => exporter,
        Err(err) => {
            dd_warn!(
                "Failed to create logs exporter: {}. Logs will not be exported.",
                err
            );
            return SdkLoggerProvider::builder().build();
        }
    };

    let telemetry_exporter = TelemetryTrackingLogExporter::new(exporter, protocol);

    let final_resource = build_otel_resource(&config, resource);

    SdkLoggerProvider::builder()
        .with_log_processor(
            opentelemetry_sdk::logs::BatchLogProcessor::builder(telemetry_exporter).build(),
        )
        .with_resource(final_resource)
        .build()
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
fn build_logs_exporter(otlp: &OtlpSignalConfig) -> Result<LogExporter, String> {
    match otlp.protocol {
        #[cfg(feature = "logs-grpc")]
        OtlpProtocol::Grpc => opentelemetry_otlp::LogExporter::builder()
            .with_tonic()
            .with_endpoint(otlp.endpoint.as_str())
            .with_timeout(otlp.timeout)
            .with_metadata(grpc_metadata(&otlp.headers))
            .build()
            .map_err(|e| format!("Failed to build OTLP gRPC exporter: {e}")),
        #[cfg(not(feature = "logs-grpc"))]
        OtlpProtocol::Grpc => Err("gRPC protocol requires 'logs-grpc' feature".to_string()),
        #[cfg(feature = "logs-http")]
        OtlpProtocol::HttpProtobuf => opentelemetry_otlp::LogExporter::builder()
            .with_http()
            .with_endpoint(otlp.endpoint.as_str())
            .with_timeout(otlp.timeout)
            .with_headers(http_headers(&otlp.headers))
            .build()
            .map_err(|e| format!("Failed to build OTLP HTTP/protobuf exporter: {e}")),
        #[cfg(not(feature = "logs-http"))]
        OtlpProtocol::HttpProtobuf => {
            Err("HTTP/protobuf protocol requires 'logs-http' feature".to_string())
        }
        OtlpProtocol::HttpJson => Err("HTTP/JSON protocol not supported".to_string()),
    }
}

#[cfg(all(test, feature = "logs-http"))]
mod tests {
    use opentelemetry::logs::{LogRecord as _, Logger as _, LoggerProvider as _};

    use super::*;
    use crate::otlp_utils::test_server;

    #[test]
    fn http_export_uses_signal_endpoint_as_is_and_sends_headers() {
        let (addr, rx) = test_server::spawn();
        let endpoint = format!("http://{addr}/custom/path");
        let config = Config::from_env_vars(&[
            ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", &endpoint),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-api-key=a%20b"),
        ]);

        let provider = create_logger_provider(Arc::new(config), None);
        let logger = provider.logger("test");
        let mut record = logger.create_log_record();
        record.set_body("hello".into());
        logger.emit(record);
        let _ = provider.force_flush();

        let request = test_server::request(&rx);
        assert!(request.starts_with("post /custom/path "), "{request}");
        assert!(request.contains("x-api-key: a b"), "{request}");
    }
}
