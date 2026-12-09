// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "metrics-http")]
use opentelemetry_otlp::WithHttpConfig;
#[cfg(feature = "metrics-grpc")]
use opentelemetry_otlp::WithTonicConfig;
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
use opentelemetry_otlp::{MetricExporter, WithExportConfig};
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::Resource;

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
use crate::configuration::OtlpProtocol;
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
use crate::core::configuration::otlp::{OtlpSignalConfig, Signal};
use crate::core::configuration::Config;
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
use crate::otlp_utils::build_otel_resource;
#[cfg(feature = "metrics-grpc")]
use crate::otlp_utils::grpc_metadata;
#[cfg(feature = "metrics-http")]
use crate::otlp_utils::http_headers;
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
use crate::telemetry_metrics_exporter::TelemetryTrackingExporter;

use crate::dd_warn;

/// A view function used to customize instrument aggregation, naming, etc.
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http", docsrs))]
pub(crate) type MetricView = Arc<
    dyn Fn(&opentelemetry_sdk::metrics::Instrument) -> Option<opentelemetry_sdk::metrics::Stream>
        + Send
        + Sync,
>;

/// Creates a meter provider with the given configuration.
///
/// Returns a no-op meter provider if metrics are disabled or if initialization fails.
/// Errors are logged but not returned to ensure metrics functionality is always available.
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub fn create_meter_provider(
    config: Arc<Config>,
    resource: Option<Resource>,
    export_interval: Option<Duration>,
    views: Vec<MetricView>,
) -> SdkMeterProvider {
    let metrics_enabled = config.metrics_otel_enabled();
    if !metrics_enabled {
        return SdkMeterProvider::builder().build();
    }

    let otlp = config.otlp_signal_config(Signal::Metrics);
    if !otlp.enabled {
        dd_warn!(
            "OTEL_METRICS_EXPORTER is set to '{}', which does not include 'otlp'. Metrics will not be exported.",
            config.otel_metrics_exporter()
        );
        return SdkMeterProvider::builder().build();
    }

    let protocol = otlp.protocol;

    if crate::otlp_utils::is_unsupported_protocol(protocol) {
        dd_warn!("UNSUPPORTED PROTOCOL: HTTP/JSON protocol is not natively supported by opentelemetry-otlp. Metrics will not be exported. Use 'grpc' or 'http/protobuf' instead.");
        return SdkMeterProvider::builder().build();
    }

    // Check for feature flag mismatches at runtime
    #[cfg(not(feature = "metrics-grpc"))]
    if matches!(protocol, OtlpProtocol::Grpc) {
        dd_warn!("FEATURE MISMATCH: Protocol 'grpc' configured but 'metrics-grpc' feature is not enabled. Metrics will not be exported. Enable 'metrics-grpc' in Cargo.toml or set OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf.");
        return SdkMeterProvider::builder().build();
    }

    #[cfg(not(feature = "metrics-http"))]
    if matches!(protocol, OtlpProtocol::HttpProtobuf) {
        dd_warn!("FEATURE MISMATCH: Protocol 'http/protobuf' configured but 'metrics-http' feature is not enabled. Metrics will not be exported. Enable 'metrics-http' in Cargo.toml or set OTEL_EXPORTER_OTLP_PROTOCOL=grpc.");
        return SdkMeterProvider::builder().build();
    }

    let temporality = config
        .otel_metrics_temporality_preference()
        .unwrap_or(opentelemetry_sdk::metrics::Temporality::Delta);

    let exporter = match build_exporter(&otlp, temporality) {
        Ok(exporter) => exporter,
        Err(err) => {
            dd_warn!(
                "Failed to create metrics exporter: {}. Metrics will not be exported.",
                err
            );
            return SdkMeterProvider::builder().build();
        }
    };

    let interval = export_interval
        .unwrap_or_else(|| Duration::from_millis(config.metric_export_interval() as u64));

    let telemetry_exporter = TelemetryTrackingExporter::new(exporter, protocol);

    let reader = opentelemetry_sdk::metrics::PeriodicReader::builder(telemetry_exporter)
        .with_interval(interval)
        .build();

    let final_resource = build_otel_resource(&config, resource);

    let mut builder = SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(final_resource);

    for view in views {
        builder = builder.with_view(move |instrument| view(instrument));
    }

    builder.build()
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
fn build_exporter(
    otlp: &OtlpSignalConfig,
    temporality: opentelemetry_sdk::metrics::Temporality,
) -> Result<MetricExporter, String> {
    match otlp.protocol {
        #[cfg(feature = "metrics-grpc")]
        OtlpProtocol::Grpc => opentelemetry_otlp::MetricExporter::builder()
            .with_tonic()
            .with_endpoint(otlp.endpoint.as_str())
            .with_timeout(otlp.timeout)
            .with_metadata(grpc_metadata(&otlp.headers))
            .with_temporality(temporality)
            .build()
            .map_err(|e| format!("Failed to build OTLP gRPC exporter: {e}")),
        #[cfg(not(feature = "metrics-grpc"))]
        OtlpProtocol::Grpc => Err("gRPC protocol requires 'metrics-grpc' feature".to_string()),
        #[cfg(feature = "metrics-http")]
        OtlpProtocol::HttpProtobuf => opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_endpoint(otlp.endpoint.as_str())
            .with_timeout(otlp.timeout)
            .with_headers(http_headers(&otlp.headers))
            .with_temporality(temporality)
            .build()
            .map_err(|e| format!("Failed to build OTLP HTTP/protobuf exporter: {e}")),
        #[cfg(not(feature = "metrics-http"))]
        OtlpProtocol::HttpProtobuf => {
            Err("HTTP/protobuf protocol requires 'metrics-http' feature".to_string())
        }
        OtlpProtocol::HttpJson => Err("HTTP/JSON protocol not supported".to_string()),
    }
}

#[cfg(all(test, feature = "metrics-http"))]
mod tests {
    use opentelemetry::metrics::MeterProvider as _;

    use super::*;
    use crate::otlp_utils::test_server;

    #[test]
    fn http_export_uses_signal_endpoint_as_is_and_sends_headers() {
        let (addr, rx) = test_server::spawn();
        let endpoint = format!("http://{addr}/custom/path");
        let config = Config::from_env_vars(&[
            ("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", &endpoint),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_HEADERS", "x-api-key=a%20b"),
        ]);

        let provider = create_meter_provider(
            Arc::new(config),
            None,
            Some(Duration::from_millis(50)),
            vec![],
        );
        provider
            .meter("test")
            .u64_counter("test.counter")
            .build()
            .add(1, &[]);

        let request = test_server::request(&rx);
        assert!(request.starts_with("post /custom/path "), "{request}");
        assert!(request.contains("x-api-key: a b"), "{request}");
    }
}
