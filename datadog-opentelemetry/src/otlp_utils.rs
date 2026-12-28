// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
use opentelemetry_sdk::Resource;

#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
use crate::{configuration::OtlpProtocol, core::configuration::Config};

#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
pub(crate) const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;
#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
pub(crate) const DEFAULT_OTLP_HTTP_PORT: u16 = 4318;

/// Builds the OpenTelemetry Resource by merging Datadog config with provided resource.
///
/// Priority order (highest to lowest):
/// 1. Config service/env/version (if explicitly set)
/// 2. Provided resource attributes
/// 3. Global tags (with DD -> OTel key mapping)
/// 4. OTel resource attributes from config
#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
pub(crate) fn build_otel_resource(config: &Config, resource: Option<Resource>) -> Resource {
    let mut resource_attrs: Vec<opentelemetry::KeyValue> = Vec::new();

    for (key, value) in config.otel_resource_attributes() {
        resource_attrs.push(opentelemetry::KeyValue::new(
            key.to_string(),
            value.to_string(),
        ));
    }

    for (key, value) in config.global_tags() {
        let otel_key = match key {
            "service" => "service.name",
            "env" => "deployment.environment",
            "version" => "service.version",
            _ => key,
        };

        resource_attrs.retain(|kv| kv.key.as_str() != otel_key);
        resource_attrs.push(opentelemetry::KeyValue::new(
            otel_key.to_string(),
            value.to_string(),
        ));
    }

    if let Some(resource) = resource {
        for (k, v) in resource.iter() {
            resource_attrs.push(opentelemetry::KeyValue::new(k.clone(), v.clone()));
        }
    }

    if !config.service_is_default() {
        resource_attrs.retain(|kv| kv.key.as_str() != "service.name");
        resource_attrs.push(opentelemetry::KeyValue::new(
            "service.name",
            config.service().to_string(),
        ));
    } else if !resource_attrs
        .iter()
        .any(|kv| kv.key.as_str() == "service.name")
    {
        resource_attrs.push(opentelemetry::KeyValue::new(
            "service.name",
            config.service().to_string(),
        ));
    }

    if let Some(env) = config.env() {
        resource_attrs.retain(|kv| kv.key.as_str() != "deployment.environment");
        resource_attrs.push(opentelemetry::KeyValue::new(
            "deployment.environment",
            env.to_string(),
        ));
    }

    if let Some(version) = config.version() {
        resource_attrs.retain(|kv| kv.key.as_str() != "service.version");
        resource_attrs.push(opentelemetry::KeyValue::new(
            "service.version",
            version.to_string(),
        ));
    }

    Resource::builder_empty()
        .with_attributes(resource_attrs)
        .build()
}

/// Validates that the protocol is not HttpJson (which is unsupported).
///
/// Returns `true` if protocol is unsupported (HttpJson), `false` otherwise.
#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
pub(crate) fn is_unsupported_protocol(protocol: OtlpProtocol) -> bool {
    matches!(protocol, OtlpProtocol::HttpJson)
}

/// Per the OTLP spec, only a base endpoint (generic `OTEL_EXPORTER_OTLP_ENDPOINT` or the default)
/// gets the signal path appended, and only over HTTP. Signal-specific endpoints are used as-is.
#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
fn append_http_signal_path(base: &str, protocol: &OtlpProtocol, path: &str) -> String {
    match protocol {
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => {
            format!("{}{path}", base.trim_end_matches('/'))
        }
        OtlpProtocol::Grpc => base.to_string(),
    }
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_protocol(config: &Config) -> OtlpProtocol {
    config
        .otlp_metrics_protocol()
        .or_else(|| config.otlp_protocol())
        .unwrap_or(OtlpProtocol::Grpc)
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_metrics_endpoint(
    config: &Config,
    protocol: &OtlpProtocol,
) -> Result<String, String> {
    let endpoint = config.otlp_metrics_endpoint();
    if !endpoint.is_empty() {
        return Ok(endpoint.to_string());
    }

    let endpoint = config.otlp_endpoint();
    if !endpoint.is_empty() {
        return Ok(append_http_signal_path(endpoint, protocol, "/v1/metrics"));
    }

    let agent_url = config.trace_agent_url();
    let host = agent_url
        .parse::<hyper::http::Uri>()
        .ok()
        .and_then(|url| url.host().map(|h| h.to_string()))
        .unwrap_or_else(|| "localhost".to_string());

    let port = match protocol {
        OtlpProtocol::Grpc => DEFAULT_OTLP_GRPC_PORT,
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => DEFAULT_OTLP_HTTP_PORT,
    };

    Ok(append_http_signal_path(
        &format!("http://{host}:{port}"),
        protocol,
        "/v1/metrics",
    ))
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_metrics_timeout(config: &Config) -> u32 {
    if config.otlp_metrics_timeout_is_default() {
        return config.otlp_timeout();
    }
    config.otlp_metrics_timeout()
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_protocol(config: &Config) -> OtlpProtocol {
    config
        .otlp_logs_protocol()
        .or_else(|| config.otlp_protocol())
        .unwrap_or(OtlpProtocol::Grpc)
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_endpoint(
    config: &Config,
    protocol: &OtlpProtocol,
) -> Result<String, String> {
    let endpoint = config.otlp_logs_endpoint();
    if !endpoint.is_empty() {
        return Ok(endpoint.to_string());
    }

    let endpoint = config.otlp_endpoint();
    if !endpoint.is_empty() {
        return Ok(append_http_signal_path(endpoint, protocol, "/v1/logs"));
    }

    let agent_url = config.trace_agent_url();
    let host = agent_url
        .parse::<hyper::http::Uri>()
        .ok()
        .and_then(|url| url.host().map(|h| h.to_string()))
        .unwrap_or_else(|| "localhost".to_string());

    let port = match protocol {
        OtlpProtocol::Grpc => DEFAULT_OTLP_GRPC_PORT,
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => DEFAULT_OTLP_HTTP_PORT,
    };

    Ok(append_http_signal_path(
        &format!("http://{host}:{port}"),
        protocol,
        "/v1/logs",
    ))
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_timeout(config: &Config) -> u32 {
    if config.otlp_logs_timeout_is_default() {
        return config.otlp_timeout();
    }
    config.otlp_logs_timeout()
}

#[cfg(all(
    test,
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
mod tests {
    use super::*;

    #[test]
    fn test_otlp_timeout_precedence() {
        // (signal, generic, expected); None means unset
        let cases = [
            (None, None, 10000),
            (None, Some(3000), 3000),
            (Some(5000), Some(3000), 5000),
            (Some(5000), None, 5000),
            // An explicit signal value equal to the default still beats the generic one.
            (Some(10000), Some(3000), 10000),
        ];
        for (signal, generic, expected) in cases {
            let mut builder = Config::builder();
            if let Some(signal) = signal {
                builder
                    .set_otlp_metrics_timeout(signal)
                    .set_otlp_logs_timeout(signal);
            }
            if let Some(generic) = generic {
                builder.set_otlp_timeout(generic);
            }
            let config = builder.build();
            assert_eq!(get_otlp_metrics_timeout(&config), expected);
            assert_eq!(get_otlp_logs_timeout(&config), expected);
        }
    }
}

#[cfg(all(
    test,
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
mod tests {
    use super::*;

    #[test]
    fn test_otlp_endpoint_path() {
        // (protocol, signal endpoint, generic endpoint, expected metrics, expected logs)
        let cases = [
            // Signal-specific endpoints are used as-is.
            (
                "http/protobuf",
                "http://c:1/custom",
                "",
                "http://c:1/custom",
                "http://c:1/custom",
            ),
            (
                "http/protobuf",
                "http://c:1/custom",
                "http://g:2",
                "http://c:1/custom",
                "http://c:1/custom",
            ),
            // A trailing slash on a signal endpoint is kept (used as-is).
            (
                "http/protobuf",
                "http://c:1/custom/",
                "",
                "http://c:1/custom/",
                "http://c:1/custom/",
            ),
            // The generic endpoint is a base: the path is appended over HTTP only.
            (
                "http/protobuf",
                "",
                "http://g:2/",
                "http://g:2/v1/metrics",
                "http://g:2/v1/logs",
            ),
            // A generic endpoint already ending in a signal path is still a base:
            // the path is appended again.
            (
                "http/protobuf",
                "",
                "http://g:2/v1/metrics",
                "http://g:2/v1/metrics/v1/metrics",
                "http://g:2/v1/metrics/v1/logs",
            ),
            (
                "http/protobuf",
                "",
                "http://g:2/v1/logs/",
                "http://g:2/v1/logs/v1/metrics",
                "http://g:2/v1/logs/v1/logs",
            ),
            ("grpc", "", "http://g:2", "http://g:2", "http://g:2"),
            // Default endpoint.
            (
                "http/protobuf",
                "",
                "",
                "http://localhost:4318/v1/metrics",
                "http://localhost:4318/v1/logs",
            ),
            (
                "grpc",
                "",
                "",
                "http://localhost:4317",
                "http://localhost:4317",
            ),
            // An empty generic endpoint with http/json falls back to the default HTTP
            // endpoint, with the signal path appended.
            (
                "http/json",
                "",
                "",
                "http://localhost:4318/v1/metrics",
                "http://localhost:4318/v1/logs",
            ),
        ];
        for (proto, signal, generic, metrics, logs) in cases {
            let config = Config::builder()
                .set_otlp_metrics_endpoint(signal.to_string())
                .set_otlp_logs_endpoint(signal.to_string())
                .set_otlp_endpoint(generic.to_string())
                .build();
            let protocol = proto.parse().unwrap();
            assert_eq!(
                get_otlp_metrics_endpoint(&config, &protocol).unwrap(),
                metrics
            );
            assert_eq!(get_otlp_logs_endpoint(&config, &protocol).unwrap(), logs);
        }
    }

    #[test]
    fn test_otlp_default_endpoint_custom_agent_host() {
        // With no OTLP endpoints configured, the host is taken from trace_agent_url and
        // combined with the default OTLP port for the protocol.
        let config = Config::builder()
            .set_trace_agent_url("http://agent-host:4242".to_string())
            .build();

        let http: OtlpProtocol = "http/protobuf".parse().unwrap();
        assert_eq!(
            get_otlp_metrics_endpoint(&config, &http).unwrap(),
            "http://agent-host:4318/v1/metrics"
        );
        assert_eq!(
            get_otlp_logs_endpoint(&config, &http).unwrap(),
            "http://agent-host:4318/v1/logs"
        );

        let grpc: OtlpProtocol = "grpc".parse().unwrap();
        assert_eq!(
            get_otlp_metrics_endpoint(&config, &grpc).unwrap(),
            "http://agent-host:4317"
        );
        assert_eq!(
            get_otlp_logs_endpoint(&config, &grpc).unwrap(),
            "http://agent-host:4317"
        );
    }
}
