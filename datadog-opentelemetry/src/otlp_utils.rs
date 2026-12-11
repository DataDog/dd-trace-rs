// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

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
        return Ok(endpoint.to_string());
    }

    Ok(default_otlp_endpoint(config, protocol))
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
pub(crate) fn get_otlp_metrics_timeout(config: &Config) -> u32 {
    let timeout = config.otlp_metrics_timeout();
    if timeout != 0 {
        return timeout;
    }
    config.otlp_timeout()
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
        return Ok(endpoint.to_string());
    }

    Ok(default_otlp_endpoint(config, protocol))
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
pub(crate) fn get_otlp_logs_timeout(config: &Config) -> u32 {
    let timeout = config.otlp_logs_timeout();
    if timeout != 0 {
        return timeout;
    }
    config.otlp_timeout()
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

/// OTLP trace export settings, with the same signal > generic > default precedence as metrics and
/// logs. Unlike metrics and logs, the signal endpoint is used as-is (spec): only a generic or
/// default endpoint is a base to which `/v1/traces` is appended.
pub(crate) mod traces {
    use std::time::Duration;

    use percent_encoding::percent_decode_str;

    use super::default_otlp_endpoint;
    use crate::{configuration::OtlpProtocol, core::configuration::Config};

    /// Whether `OTEL_TRACES_EXPORTER` selects OTLP: `none` disables it, and a list without `otlp`
    /// (empty or only unsupported entries) leaves the native export in place. An explicit
    /// `DD_TRACE_AGENT_PROTOCOL_VERSION` also leaves the native export in place.
    pub(crate) fn enabled(config: &Config) -> bool {
        let has = |name: &str| {
            config
                .otel_traces_exporter()
                .split(',')
                .any(|exporter| exporter.trim().eq_ignore_ascii_case(name))
        };
        has("otlp") && !has("none") && !config.trace_agent_protocol_version_is_set()
    }

    /// Whether traces are exported over OTLP with OTel semantics.
    pub(crate) fn otel_semantics(config: &Config) -> bool {
        config.trace_otel_semantics_enabled() && enabled(config)
    }

    pub(crate) fn protocol(config: &Config) -> OtlpProtocol {
        config
            .otlp_traces_protocol()
            .or_else(|| config.otlp_protocol())
            .unwrap_or(OtlpProtocol::HttpProtobuf)
    }

    pub(crate) fn endpoint(config: &Config, protocol: &OtlpProtocol) -> String {
        let endpoint = config.otlp_traces_endpoint();
        if !endpoint.is_empty() {
            return endpoint.to_string();
        }
        let base = match config.otlp_endpoint() {
            "" => default_otlp_endpoint(config, protocol),
            generic => generic.to_string(),
        };
        match protocol {
            OtlpProtocol::Grpc => base,
            _ => format!("{}/v1/traces", base.trim_end_matches('/')),
        }
    }

    pub(crate) fn timeout(config: &Config) -> Duration {
        let ms = [config.otlp_traces_timeout(), config.otlp_timeout()]
            .into_iter()
            .find(|ms| *ms != 0);
        Duration::from_millis(ms.unwrap_or(10_000).into())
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
mod tests {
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
            // gRPC: no suffix, other default port; the signal protocol wins over the generic one.
            ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL=grpc OTEL_EXPORTER_OTLP_PROTOCOL=http/json", "http://localhost:4317", "grpc"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT=http://c:4317 OTEL_EXPORTER_OTLP_PROTOCOL=grpc", "http://c:4317", "grpc"),
            // Empty values are unset.
            ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT= OTEL_EXPORTER_OTLP_TRACES_PROTOCOL= OTEL_EXPORTER_OTLP_ENDPOINT=http://g:2", "http://g:2/v1/traces", "http/protobuf"),
        ] {
            let config = config(env);
            let protocol_got = traces::protocol(&config);
            assert_eq!(protocol_got, protocol.parse().unwrap(), "{env}");
            assert_eq!(traces::endpoint(&config, &protocol_got), endpoint, "{env}");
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
            ("otlp,none", false),
            ("", false),
            ("invalid", false),
        ] {
            let env = format!("OTEL_TRACES_EXPORTER={value}");
            assert_eq!(traces::enabled(&config(&env)), enabled, "{value}");
        }
    }

    #[test]
    fn otel_env_vars_disable_tracing_and_native_export_override() {
        for (env, tracing, otlp) in [
            ("", true, false),
            ("OTEL_TRACES_EXPORTER=otlp", true, true),
            // `DD_TRACE_AGENT_PROTOCOL_VERSION` selects the native export.
            (
                "OTEL_TRACES_EXPORTER=otlp DD_TRACE_AGENT_PROTOCOL_VERSION=0.4",
                true,
                false,
            ),
            ("OTEL_TRACES_EXPORTER=none", false, false),
            (
                "OTEL_SDK_DISABLED=true OTEL_TRACES_EXPORTER=otlp",
                false,
                true,
            ),
            (
                "OTEL_SDK_DISABLED=false OTEL_TRACES_EXPORTER=otlp",
                true,
                true,
            ),
            // `DD_TRACE_ENABLED` takes precedence.
            ("OTEL_SDK_DISABLED=true DD_TRACE_ENABLED=true", true, false),
        ] {
            let config = config(env);
            assert_eq!(config.enabled(), tracing, "{env}");
            assert_eq!(traces::enabled(&config), otlp, "{env}");
        }
    }

    #[test]
    fn reported_traces_timeout() {
        for (value, expected) in [("500", 500), ("0", 0), ("-1", 10000), ("", 10000)] {
            let config = config(&format!("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT={value}"));
            assert_eq!(config.otlp_traces_timeout(), expected, "{value:?}");
        }
        assert_eq!(config("").otlp_traces_timeout(), 10000);
    }
}
