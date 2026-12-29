// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

#[cfg(any(
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
use opentelemetry_sdk::Resource;

use crate::{configuration::OtlpProtocol, core::configuration::Config};

const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;
const DEFAULT_OTLP_HTTP_PORT: u16 = 4318;
const UNIX_SOCKET_SCHEME: &str = "unix://";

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
/// A `unix://` endpoint is a socket path, not a URL path, so it is kept as given, and a query
/// string or fragment stays after the appended path.
fn append_http_signal_path(base: &str, protocol: &OtlpProtocol, path: &str) -> String {
    if matches!(protocol, OtlpProtocol::Grpc) || base.starts_with(UNIX_SOCKET_SCHEME) {
        return base.to_string();
    }
    let (url, suffix) = base.split_at(base.find(['?', '#']).unwrap_or(base.len()));
    format!("{}{path}{suffix}", url.trim_end_matches('/'))
}

/// The agent host with the default OTLP port of `protocol`.
fn default_otlp_endpoint(config: &Config, protocol: &OtlpProtocol) -> String {
    let host = config
        .trace_agent_url()
        .parse::<hyper::http::Uri>()
        .ok()
        .and_then(|url| url.host().map(|h| h.to_string()))
        .unwrap_or_else(|| "localhost".to_string());
    let port = match protocol {
        OtlpProtocol::Grpc => DEFAULT_OTLP_GRPC_PORT,
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => DEFAULT_OTLP_HTTP_PORT,
    };
    format!("http://{host}:{port}")
}

/// The per-signal OTLP settings the shared resolver works on: the signal-specific getters,
/// the signal path and the signal defaults.
struct OtlpSignal {
    /// Signal-specific endpoint, empty when unset.
    endpoint: fn(&Config) -> &str,
    /// Signal-specific protocol, `None` when unset.
    protocol: fn(&Config) -> Option<OtlpProtocol>,
    /// Signal-specific timeout in milliseconds.
    timeout: fn(&Config) -> u32,
    /// Whether the signal timeout counts as set: traces consider any explicitly set value
    /// (even 0 or the default); metrics and logs keep the existing `!= 0` semantics.
    timeout_is_set: fn(&Config) -> bool,
    /// Signal path appended to base endpoints over HTTP (`/v1/<signal>`).
    path: &'static str,
    /// Protocol when neither the signal nor the generic variable is set.
    default_protocol: OtlpProtocol,
}

const TRACES: OtlpSignal = OtlpSignal {
    endpoint: Config::otlp_traces_endpoint,
    protocol: Config::otlp_traces_protocol,
    timeout: Config::otlp_traces_timeout,
    timeout_is_set: traces_timeout_is_set,
    path: "/v1/traces",
    default_protocol: OtlpProtocol::HttpProtobuf,
};

fn traces_timeout_is_set(config: &Config) -> bool {
    !config.otlp_traces_timeout_is_default()
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
const METRICS: OtlpSignal = OtlpSignal {
    endpoint: Config::otlp_metrics_endpoint,
    protocol: Config::otlp_metrics_protocol,
    timeout: Config::otlp_metrics_timeout,
    timeout_is_set: metrics_timeout_is_set,
    path: "/v1/metrics",
    default_protocol: OtlpProtocol::Grpc,
};

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
fn metrics_timeout_is_set(config: &Config) -> bool {
    config.otlp_metrics_timeout() != 0
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
const LOGS: OtlpSignal = OtlpSignal {
    endpoint: Config::otlp_logs_endpoint,
    protocol: Config::otlp_logs_protocol,
    timeout: Config::otlp_logs_timeout,
    timeout_is_set: logs_timeout_is_set,
    path: "/v1/logs",
    default_protocol: OtlpProtocol::Grpc,
};

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
fn logs_timeout_is_set(config: &Config) -> bool {
    config.otlp_logs_timeout() != 0
}

/// Signal protocol > generic protocol > signal default.
fn resolve_protocol(config: &Config, signal: &OtlpSignal) -> OtlpProtocol {
    (signal.protocol)(config)
        .or_else(|| config.otlp_protocol())
        .unwrap_or(signal.default_protocol)
}

/// Signal endpoint as-is > generic endpoint (or the default) as a base with the signal path
/// appended over HTTP.
fn resolve_endpoint(config: &Config, signal: &OtlpSignal, protocol: &OtlpProtocol) -> String {
    let endpoint = (signal.endpoint)(config);
    if !endpoint.is_empty() {
        return endpoint.to_string();
    }
    let base = match config.otlp_endpoint() {
        "" => default_otlp_endpoint(config, protocol),
        generic => generic.to_string(),
    };
    append_http_signal_path(&base, protocol, signal.path)
}

/// Signal timeout when set > generic timeout (default 10s).
fn resolve_timeout(config: &Config, signal: &OtlpSignal) -> Duration {
    let ms = if (signal.timeout_is_set)(config) {
        (signal.timeout)(config)
    } else {
        config.otlp_timeout()
    };
    Duration::from_millis(ms.into())
}

/// Whether the comma-separated exporter list contains `name`, trimmed and case-insensitive, so
/// values like `NONE` or `otlp,none` behave the same on every signal.
pub(crate) fn exporter_list_contains(value: &str, name: &str) -> bool {
    value
        .split(',')
        .any(|exporter| exporter.trim().eq_ignore_ascii_case(name))
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_protocol(config: &Config) -> OtlpProtocol {
    resolve_protocol(config, &METRICS)
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_metrics_endpoint(config: &Config, protocol: &OtlpProtocol) -> String {
    resolve_endpoint(config, &METRICS, protocol)
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_metrics_timeout(config: &Config) -> Duration {
    resolve_timeout(config, &METRICS)
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_protocol(config: &Config) -> OtlpProtocol {
    resolve_protocol(config, &LOGS)
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_endpoint(config: &Config, protocol: &OtlpProtocol) -> String {
    resolve_endpoint(config, &LOGS, protocol)
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_timeout(config: &Config) -> Duration {
    resolve_timeout(config, &LOGS)
}

/// OTLP trace export settings, resolved by the shared `OtlpSignal` resolver with the same
/// signal > generic > default precedence as metrics and logs.
#[allow(dead_code)] // used by the trace export, not wired yet
pub(crate) mod traces {
    use std::time::Duration;

    use percent_encoding::percent_decode_str;

    use super::{
        exporter_list_contains, resolve_endpoint, resolve_protocol, resolve_timeout, TRACES,
    };
    use crate::{configuration::OtlpProtocol, core::configuration::Config};

    /// Whether `OTEL_TRACES_EXPORTER` selects OTLP: `none` disables it, and a list without `otlp`
    /// (empty or only unsupported entries) leaves the native export in place.
    pub(crate) fn enabled(config: &Config) -> bool {
        let exporters = config.otel_traces_exporter();
        exporter_list_contains(exporters, "otlp") && !exporter_list_contains(exporters, "none")
    }

    pub(crate) fn protocol(config: &Config) -> OtlpProtocol {
        resolve_protocol(config, &TRACES)
    }

    pub(crate) fn endpoint(config: &Config, protocol: &OtlpProtocol) -> String {
        resolve_endpoint(config, &TRACES, protocol)
    }

    pub(crate) fn timeout(config: &Config) -> Duration {
        resolve_timeout(config, &TRACES)
    }

    /// The signal headers if set, else the generic ones: `k1=v1,k2=v2` with percent-encoded
    /// values. Malformed entries are skipped.
    pub(crate) fn headers(config: &Config) -> Vec<(String, String)> {
        let headers = Some(config.otlp_traces_headers())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| config.otlp_headers());
        headers
            .split(',')
            .filter_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                let key = key.trim();
                let value = percent_decode_str(value.trim()).decode_utf8_lossy();
                (!key.is_empty()).then(|| (key.to_string(), value.into_owned()))
            })
            .collect()
    }
}

#[cfg(test)]
mod traces_tests {
    use super::*;

    fn config(env: &str) -> Config {
        let vars: Vec<_> = env
            .split_whitespace()
            .filter_map(|kv| kv.split_once('='))
            .collect();
        Config::from_env_vars(&vars)
    }

    #[test]
    fn traces_endpoint_and_protocol() {
        // (env, expected endpoint, expected protocol)
        for (env, endpoint, protocol) in [
            ("", "http://localhost:4318/v1/traces", "http/protobuf"),
            ("DD_TRACE_AGENT_URL=http://agent:8126", "http://agent:4318/v1/traces", "http/protobuf"),
            // The signal variable wins and is used as-is.
            ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://s:1/x OTEL_EXPORTER_OTLP_ENDPOINT=http://g:2", "http://s:1/x", "http/protobuf"),
            // The generic endpoint is a base: the suffix is appended and the base path is kept.
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4318/otel", "http://c:4318/otel/v1/traces", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4318/otel/", "http://c:4318/otel/v1/traces", "http/protobuf"),
            // A query string or fragment stays after the appended path.
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318/otel?token=abc", "http://collector:4318/otel/v1/traces?token=abc", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4318/otel/?a=1#frag OTEL_EXPORTER_OTLP_PROTOCOL=http/json", "http://c:4318/otel/v1/traces?a=1#frag", "http/json"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4318#frag", "http://c:4318/v1/traces#frag", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4317/otel?a=1 OTEL_EXPORTER_OTLP_PROTOCOL=grpc", "http://c:4317/otel?a=1", "grpc"),
            // A unix socket path is not a URL path: it is kept as given, over HTTP and gRPC.
            ("OTEL_EXPORTER_OTLP_ENDPOINT=unix:///var/run/otel.sock", "unix:///var/run/otel.sock", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=unix:///var/run/otel.sock OTEL_EXPORTER_OTLP_PROTOCOL=grpc", "unix:///var/run/otel.sock", "grpc"),
            // gRPC: no suffix, other default port; the signal protocol wins over the generic one.
            ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL=grpc OTEL_EXPORTER_OTLP_PROTOCOL=http/json", "http://localhost:4317", "grpc"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4317 OTEL_EXPORTER_OTLP_PROTOCOL=grpc", "http://c:4317", "grpc"),
            // Empty values are unset.
            ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT= OTEL_EXPORTER_OTLP_TRACES_PROTOCOL= OTEL_EXPORTER_OTLP_ENDPOINT=http://g:2", "http://g:2/v1/traces", "http/protobuf"),
        ] {
            let config = config(env);
            let got = traces::protocol(&config);
            assert_eq!(got, protocol.parse().unwrap(), "{env}");
            assert_eq!(traces::endpoint(&config, &got), endpoint, "{env}");
        }
    }

    #[test]
    fn traces_timeout_and_headers() {
        let timeout = |env| traces::timeout(&config(env)).as_millis();
        assert_eq!(timeout(""), 10_000);
        assert_eq!(timeout("OTEL_EXPORTER_OTLP_TIMEOUT=2000"), 2000);
        assert_eq!(
            timeout("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=1000 OTEL_EXPORTER_OTLP_TIMEOUT=2000"),
            1000
        );
        // A signal timeout equal to the default still wins.
        assert_eq!(
            timeout("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=10000 OTEL_EXPORTER_OTLP_TIMEOUT=2000"),
            10_000
        );
        // An explicitly set signal timeout of 0 also wins: it is not the default.
        assert_eq!(
            timeout("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=0 OTEL_EXPORTER_OTLP_TIMEOUT=2000"),
            0
        );

        let headers = |env| traces::headers(&config(env));
        let signal = "OTEL_EXPORTER_OTLP_TRACES_HEADERS=a=b%2Cc,k=x%20y,bad,=nokey OTEL_EXPORTER_OTLP_HEADERS=g=1";
        assert_eq!(
            headers(signal),
            [("a".into(), "b,c".into()), ("k".into(), "x y".into())]
        );
        assert_eq!(
            headers("OTEL_EXPORTER_OTLP_TRACES_HEADERS= OTEL_EXPORTER_OTLP_HEADERS=g=1"),
            [("g".into(), "1".into())]
        );
    }

    #[test]
    fn traces_exporter_list() {
        for (value, enabled) in [
            ("otlp", true),
            ("OTLP", true),
            ("console,otlp", true),
            ("none", false),
            ("NONE", false),
            ("otlp,none", false),
            ("otlp,NONE", false),
            ("", false),
            ("invalid", false),
        ] {
            let env = format!("OTEL_TRACES_EXPORTER={value}");
            assert_eq!(traces::enabled(&config(&env)), enabled, "{value}");
        }
    }
}

#[cfg(test)]
mod exporter_list_tests {
    use super::exporter_list_contains;

    #[test]
    fn test_exporter_list_contains() {
        // (list, entry, expected)
        for (value, name, expected) in [
            ("otlp", "otlp", true),
            ("OTLP", "otlp", true),
            ("console,otlp", "otlp", true),
            (" console , otlp ", "otlp", true),
            ("otlp,none", "none", true),
            ("NONE", "none", true),
            ("none", "otlp", false),
            ("", "otlp", false),
            ("invalid", "otlp", false),
        ] {
            assert_eq!(exporter_list_contains(value, name), expected, "{value:?}");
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
            // A query string or fragment stays after the appended path.
            (
                "http/protobuf",
                "",
                "http://g:2/otel?token=abc",
                "http://g:2/otel/v1/metrics?token=abc",
                "http://g:2/otel/v1/logs?token=abc",
            ),
            (
                "http/json",
                "",
                "http://g:2/otel/?a=1#frag",
                "http://g:2/otel/v1/metrics?a=1#frag",
                "http://g:2/otel/v1/logs?a=1#frag",
            ),
            (
                "http/protobuf",
                "",
                "http://g:2#frag",
                "http://g:2/v1/metrics#frag",
                "http://g:2/v1/logs#frag",
            ),
            (
                "grpc",
                "",
                "http://g:2/otel?token=abc",
                "http://g:2/otel?token=abc",
                "http://g:2/otel?token=abc",
            ),
            // A unix socket path is not a URL path: it is kept as given.
            (
                "http/protobuf",
                "",
                "unix:///var/run/otel.sock",
                "unix:///var/run/otel.sock",
                "unix:///var/run/otel.sock",
            ),
            (
                "grpc",
                "",
                "unix:///var/run/otel.sock",
                "unix:///var/run/otel.sock",
                "unix:///var/run/otel.sock",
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
            assert_eq!(get_otlp_metrics_endpoint(&config, &protocol), metrics);
            assert_eq!(get_otlp_logs_endpoint(&config, &protocol), logs);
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
            get_otlp_metrics_endpoint(&config, &http),
            "http://agent-host:4318/v1/metrics"
        );
        assert_eq!(
            get_otlp_logs_endpoint(&config, &http),
            "http://agent-host:4318/v1/logs"
        );

        let grpc: OtlpProtocol = "grpc".parse().unwrap();
        assert_eq!(
            get_otlp_metrics_endpoint(&config, &grpc),
            "http://agent-host:4317"
        );
        assert_eq!(
            get_otlp_logs_endpoint(&config, &grpc),
            "http://agent-host:4317"
        );
    }

    #[test]
    fn test_otlp_default_protocols() {
        // Metrics and logs keep their existing default protocol, grpc (traces default to
        // http/protobuf, see traces_tests).
        let config = Config::builder().build();
        assert_eq!(get_otlp_protocol(&config), OtlpProtocol::Grpc);
        assert_eq!(get_otlp_logs_protocol(&config), OtlpProtocol::Grpc);
    }

    #[test]
    fn test_otlp_metrics_logs_timeout_precedence() {
        // Metrics and logs keep their existing behaviour: the signal timeout defaults to
        // 10s and only an explicit 0 yields to the generic timeout (the generic fallback for
        // unset signal timeouts is a separate follow-up change).
        // (signal timeout, generic timeout, expected milliseconds; None means unset)
        let cases = [
            (None, None, 10_000),
            (None, Some(2000), 10_000),
            (Some(0), Some(2000), 2000),
            (Some(0), None, 10_000),
            (Some(5000), Some(2000), 5000),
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
            assert_eq!(
                get_otlp_metrics_timeout(&config).as_millis(),
                expected,
                "metrics: signal={signal:?}, generic={generic:?}"
            );
            assert_eq!(
                get_otlp_logs_timeout(&config).as_millis(),
                expected,
                "logs: signal={signal:?}, generic={generic:?}"
            );
        }
    }
}
