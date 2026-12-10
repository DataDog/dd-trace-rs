// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Shared OTLP export settings resolution for traces, metrics and logs.
//!
//! Precedence, highest first: `OTEL_EXPORTER_OTLP_<SIGNAL>_*`, generic `OTEL_EXPORTER_OTLP_*`,
//! defaults. Empty values count as unset. A signal specific endpoint is used as-is; a generic (or
//! default) endpoint is a base URL and gets `/v1/<signal>` appended for the HTTP protocols.

// The resolver is consumed by the trace export, not wired yet: some items are unused without
// the metrics/logs features.
#![allow(dead_code)]

use std::time::Duration;

use percent_encoding::percent_decode_str;

use super::{Config, OtlpProtocol};

const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;
const DEFAULT_OTLP_HTTP_PORT: u16 = 4318;
pub(super) const DEFAULT_OTLP_TIMEOUT_MS: u32 = 10_000;

/// A telemetry signal exported over OTLP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signal {
    Traces,
    Metrics,
    Logs,
}

impl Signal {
    /// Path appended to a base endpoint for the HTTP protocols.
    fn http_path(self) -> &'static str {
        match self {
            Signal::Traces => "/v1/traces",
            Signal::Metrics => "/v1/metrics",
            Signal::Logs => "/v1/logs",
        }
    }

    /// Protocol used when neither the signal nor the generic variable is set.
    ///
    /// Metrics and logs keep their historical gRPC default.
    pub(super) fn default_protocol(self) -> OtlpProtocol {
        match self {
            Signal::Traces => OtlpProtocol::HttpProtobuf,
            Signal::Metrics | Signal::Logs => OtlpProtocol::Grpc,
        }
    }
}

/// Fully resolved OTLP export settings of one signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OtlpSignalConfig {
    /// Whether OTLP export is selected for this signal.
    pub enabled: bool,
    /// Endpoint to send to, to be used as-is.
    pub endpoint: String,
    pub protocol: OtlpProtocol,
    /// Percent-decoded headers.
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
}

impl Config {
    /// Resolves the OTLP export settings of `signal` (see [`OtlpSignalConfig`]).
    pub(crate) fn otlp_signal_config(&self, signal: Signal) -> OtlpSignalConfig {
        let (dd_enabled, exporters, endpoint, protocol, headers, timeout) = match signal {
            Signal::Traces => (
                true,
                self.otel_traces_exporter(),
                self.otlp_traces_endpoint(),
                self.otlp_traces_protocol(),
                self.otlp_traces_headers(),
                &self.otlp_traces_timeout,
            ),
            Signal::Metrics => (
                self.metrics_otel_enabled(),
                self.otel_metrics_exporter(),
                self.otlp_metrics_endpoint(),
                self.otlp_metrics_protocol(),
                self.otlp_metrics_headers(),
                &self.otlp_metrics_timeout,
            ),
            Signal::Logs => (
                self.logs_otel_enabled(),
                self.otel_logs_exporter(),
                self.otlp_logs_endpoint(),
                self.otlp_logs_protocol(),
                self.otlp_logs_headers(),
                &self.otlp_logs_timeout,
            ),
        };
        let protocol = protocol
            .or(self.otlp_protocol())
            .unwrap_or_else(|| signal.default_protocol());
        let headers = if headers.trim().is_empty() {
            self.otlp_headers()
        } else {
            headers
        };
        // The signal timeout only wins when it was explicitly set.
        let timeout_ms = (!timeout.is_default_value())
            .then(|| *timeout.value())
            .filter(|ms| *ms != 0)
            .or_else(|| Some(self.otlp_timeout()).filter(|ms| *ms != 0))
            .unwrap_or(DEFAULT_OTLP_TIMEOUT_MS);

        OtlpSignalConfig {
            enabled: dd_enabled && otlp_selected(signal, exporters),
            endpoint: resolve_endpoint(
                signal,
                protocol,
                endpoint,
                self.otlp_endpoint(),
                &self.trace_agent_url(),
            ),
            protocol,
            headers: parse_headers(headers),
            timeout: Duration::from_millis(timeout_ms.into()),
        }
    }
}

/// Resolves the endpoint: `signal_endpoint` as-is, else `generic_endpoint` (or the default one,
/// built from the host of `agent_url`) as a base.
pub(super) fn resolve_endpoint(
    signal: Signal,
    protocol: OtlpProtocol,
    signal_endpoint: &str,
    generic_endpoint: &str,
    agent_url: &str,
) -> String {
    let signal_endpoint = signal_endpoint.trim();
    if !signal_endpoint.is_empty() {
        return signal_endpoint.to_string();
    }

    let generic_endpoint = generic_endpoint.trim();
    let base = if generic_endpoint.is_empty() {
        default_base_endpoint(protocol, agent_url)
    } else {
        generic_endpoint.to_string()
    };
    match protocol {
        OtlpProtocol::Grpc => base,
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => {
            format!("{}{}", base.trim_end_matches('/'), signal.http_path())
        }
    }
}

fn default_base_endpoint(protocol: OtlpProtocol, agent_url: &str) -> String {
    let host = agent_url
        .parse::<hyper::http::Uri>()
        .ok()
        .and_then(|url| url.host().map(str::to_string))
        .unwrap_or_else(|| "localhost".to_string());
    let port = match protocol {
        OtlpProtocol::Grpc => DEFAULT_OTLP_GRPC_PORT,
        OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => DEFAULT_OTLP_HTTP_PORT,
    };
    format!("http://{host}:{port}")
}

/// Whether OTLP is selected by the comma separated exporter list.
///
/// `none` disables the signal, `otlp` enables it, other entries are ignored. A list with neither
/// (empty or only unsupported entries) is treated as unset: traces default to off, metrics and
/// logs to on.
pub(super) fn otlp_selected(signal: Signal, exporters: &str) -> bool {
    let has = |name: &str| {
        exporters
            .split(',')
            .any(|exporter| exporter.trim().eq_ignore_ascii_case(name))
    };
    if has("none") {
        return false;
    }
    has("otlp") || signal != Signal::Traces
}

/// Parses `k1=v1,k2=v2`, percent-decoding values. Malformed entries are skipped.
pub(super) fn parse_headers(headers: &str) -> Vec<(String, String)> {
    headers
        .split(',')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            let value = percent_decode_str(value.trim()).decode_utf8_lossy();
            Some((key.to_string(), value.into_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNALS: [(Signal, &str, &str); 3] = [
        (Signal::Traces, "TRACES", "traces"),
        (Signal::Metrics, "METRICS", "metrics"),
        (Signal::Logs, "LOGS", "logs"),
    ];

    /// Resolves every signal with `env`, a space separated list of `KEY=VALUE` where `{S}` / `{s}`
    /// stand for the upper / lower case signal name, and returns `(signal name, config)`.
    fn resolve_all(env: &str) -> Vec<(&'static str, OtlpSignalConfig)> {
        SIGNALS
            .iter()
            .map(|(signal, upper, lower)| {
                let env = env.replace("{S}", upper).replace("{s}", lower);
                let vars: Vec<_> = env
                    .split_whitespace()
                    .filter_map(|kv| kv.split_once('='))
                    .collect();
                (
                    *lower,
                    Config::from_env_vars(&vars).otlp_signal_config(*signal),
                )
            })
            .collect()
    }

    #[test]
    fn endpoint_and_protocol() {
        const GENERIC: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
        const HTTP: &str = "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf";
        // (env, expected endpoint, expected protocol), the same for every signal.
        let rows = [
            // The signal endpoint wins over the generic one and is used as-is.
            (format!("OTEL_EXPORTER_OTLP_{{S}}_ENDPOINT=http://sig:4318/x {GENERIC}=http://g:4318 {HTTP}"), "http://sig:4318/x", "http/protobuf"),
            // The generic endpoint is a base: the suffix is appended and the base path is kept.
            (format!("{GENERIC}=http://col:4318/otel {HTTP}"), "http://col:4318/otel/v1/{s}", "http/protobuf"),
            (format!("{GENERIC}=http://col:4318/otel/ {HTTP}"), "http://col:4318/otel/v1/{s}", "http/protobuf"),
            // No suffix for gRPC.
            (format!("{GENERIC}=http://col:4317 OTEL_EXPORTER_OTLP_{{S}}_PROTOCOL=grpc"), "http://col:4317", "grpc"),
            // The signal protocol wins over the generic one.
            (format!("OTEL_EXPORTER_OTLP_{{S}}_PROTOCOL=grpc {HTTP}"), "http://localhost:4317", "grpc"),
            (HTTP.to_string(), "http://localhost:4318/v1/{s}", "http/protobuf"),
            // Default endpoint: the agent host, with the port of the protocol.
            (format!("DD_TRACE_AGENT_URL=http://agent.local:8126 {HTTP}"), "http://agent.local:4318/v1/{s}", "http/protobuf"),
            // Empty values are unset.
            (format!("OTEL_EXPORTER_OTLP_{{S}}_ENDPOINT= OTEL_EXPORTER_OTLP_{{S}}_PROTOCOL= {GENERIC}=http://g:4317 OTEL_EXPORTER_OTLP_PROTOCOL=grpc"), "http://g:4317", "grpc"),
        ];
        for (env, endpoint, protocol) in rows {
            for ((lower, cfg), _) in resolve_all(&env).into_iter().zip(SIGNALS) {
                assert_eq!(
                    cfg.endpoint,
                    endpoint.replace("{s}", lower),
                    "{lower} {env}"
                );
                assert_eq!(cfg.protocol, protocol.parse().unwrap(), "{lower} {env}");
            }
        }
    }

    #[test]
    fn defaults() {
        // Traces default to http/protobuf and are off, metrics and logs keep their gRPC default.
        for (lower, cfg) in resolve_all("") {
            let traces = lower == "traces";
            assert_eq!(cfg.enabled, !traces, "{lower}");
            assert_eq!(cfg.timeout, Duration::from_secs(10), "{lower}");
            let (protocol, endpoint) = match traces {
                true => (
                    OtlpProtocol::HttpProtobuf,
                    "http://localhost:4318/v1/traces",
                ),
                false => (OtlpProtocol::Grpc, "http://localhost:4317"),
            };
            assert_eq!(
                (cfg.protocol, cfg.endpoint.as_str()),
                (protocol, endpoint),
                "{lower}"
            );
        }
    }

    #[test]
    fn timeout_precedence() {
        const SIGNAL: &str = "OTEL_EXPORTER_OTLP_{S}_TIMEOUT";
        const GENERIC: &str = "OTEL_EXPORTER_OTLP_TIMEOUT=2000";
        // A signal timeout equal to the default still wins over the generic one.
        for (env, ms) in [
            (GENERIC.to_string(), 2000),
            (format!("{SIGNAL}=1000 {GENERIC}"), 1000),
            (format!("{SIGNAL}=10000 {GENERIC}"), 10_000),
        ] {
            for (lower, cfg) in resolve_all(&env) {
                assert_eq!(cfg.timeout, Duration::from_millis(ms), "{lower} {env}");
            }
        }
    }

    #[test]
    fn headers_are_percent_decoded_and_signal_wins() {
        let signal = "OTEL_EXPORTER_OTLP_{S}_HEADERS=api-key=a%2Cb%3Dc,other=x%20y,bad,=nokey";
        for (lower, cfg) in resolve_all(&format!("{signal} OTEL_EXPORTER_OTLP_HEADERS=generic=1")) {
            let expected =
                [("api-key", "a,b=c"), ("other", "x y")].map(|(k, v)| (k.into(), v.into()));
            assert_eq!(cfg.headers, expected, "{lower}");
        }
        // Empty signal headers fall back to the generic ones.
        for (lower, cfg) in
            resolve_all("OTEL_EXPORTER_OTLP_{S}_HEADERS= OTEL_EXPORTER_OTLP_HEADERS=k=v")
        {
            assert_eq!(cfg.headers, [("k".into(), "v".into())], "{lower}");
        }
    }

    #[test]
    fn exporter_list_parsing() {
        // (value, enabled for traces)
        for (value, enabled) in [
            ("otlp", true),
            ("OTLP", true),
            ("console,otlp", true),
            ("none", false),
        ] {
            let env = format!("OTEL_TRACES_EXPORTER={value}");
            assert_eq!(resolve_all(&env)[0].1.enabled, enabled, "{value}");
        }
        // Non-regression: empty and invalid lists are treated as unset (on for metrics and logs,
        // off for traces), `none` disables.
        for (value, enabled) in [
            ("", true),
            ("invalid", true),
            ("console,jaeger", true),
            ("none", false),
        ] {
            let all = resolve_all(&format!(
                "OTEL_METRICS_EXPORTER={value} OTEL_LOGS_EXPORTER={value}"
            ));
            assert!(!all[0].1.enabled);
            assert_eq!(all[1].1.enabled, enabled, "metrics {value:?}");
            assert_eq!(all[2].1.enabled, enabled, "logs {value:?}");
        }
        assert!(!resolve_all("DD_LOGS_OTEL_ENABLED=false")[2].1.enabled);
    }
}
