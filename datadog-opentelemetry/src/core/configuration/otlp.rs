// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Shared OTLP export settings resolution for traces, metrics and logs.
//!
//! Precedence, highest first: `OTEL_EXPORTER_OTLP_<SIGNAL>_*`, generic `OTEL_EXPORTER_OTLP_*`,
//! defaults. Empty values count as unset. A signal specific endpoint is used as-is; a generic (or
//! default) endpoint is a base URL and gets `/v1/<signal>` appended for the HTTP protocols.

use std::time::Duration;

use percent_encoding::percent_decode_str;

use super::configuration::OtlpProtocol;

const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;
const DEFAULT_OTLP_HTTP_PORT: u16 = 4318;
const DEFAULT_OTLP_TIMEOUT_MS: u32 = 10_000;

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
    fn default_protocol(self) -> OtlpProtocol {
        match self {
            Signal::Traces => OtlpProtocol::HttpProtobuf,
            Signal::Metrics | Signal::Logs => OtlpProtocol::Grpc,
        }
    }
}

/// Compression applied to OTLP payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OtlpCompression {
    None,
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
    pub compression: OtlpCompression,
}

/// Unresolved settings of one signal, as read from the configuration sources.
pub(crate) struct RawOtlpSettings<'a> {
    /// `false` when a Datadog setting disables the signal.
    pub dd_enabled: bool,
    /// Comma separated `OTEL_<SIGNAL>_EXPORTER` value.
    pub exporters: &'a str,
    pub signal_endpoint: &'a str,
    pub generic_endpoint: &'a str,
    pub signal_protocol: Option<OtlpProtocol>,
    pub generic_protocol: Option<OtlpProtocol>,
    pub signal_headers: &'a str,
    pub generic_headers: &'a str,
    /// `None` when the signal timeout is not set.
    pub signal_timeout_ms: Option<u32>,
    pub generic_timeout_ms: u32,
    /// Trace agent URL, the host of which is used for the default endpoint.
    pub agent_url: &'a str,
}

/// Applies the precedence rules to `raw`.
pub(crate) fn resolve_otlp_signal_config(
    signal: Signal,
    raw: &RawOtlpSettings,
) -> OtlpSignalConfig {
    let protocol = raw
        .signal_protocol
        .or(raw.generic_protocol)
        .unwrap_or_else(|| signal.default_protocol());
    let headers = if raw.signal_headers.trim().is_empty() {
        raw.generic_headers
    } else {
        raw.signal_headers
    };
    let timeout_ms = raw
        .signal_timeout_ms
        .filter(|ms| *ms != 0)
        .or_else(|| Some(raw.generic_timeout_ms).filter(|ms| *ms != 0))
        .unwrap_or(DEFAULT_OTLP_TIMEOUT_MS);

    OtlpSignalConfig {
        enabled: raw.dd_enabled && otlp_selected(signal, raw.exporters),
        endpoint: resolve_endpoint(signal, protocol, raw),
        protocol,
        headers: parse_headers(headers),
        timeout: Duration::from_millis(timeout_ms.into()),
        compression: OtlpCompression::None,
    }
}

fn resolve_endpoint(signal: Signal, protocol: OtlpProtocol, raw: &RawOtlpSettings) -> String {
    let signal_endpoint = raw.signal_endpoint.trim();
    if !signal_endpoint.is_empty() {
        return signal_endpoint.to_string();
    }

    let generic_endpoint = raw.generic_endpoint.trim();
    let base = if generic_endpoint.is_empty() {
        default_base_endpoint(protocol, raw.agent_url)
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
fn otlp_selected(signal: Signal, exporters: &str) -> bool {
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
fn parse_headers(headers: &str) -> Vec<(String, String)> {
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
    use crate::core::configuration::Config;

    fn resolve(signal: Signal, env: &[(&str, &str)]) -> OtlpSignalConfig {
        Config::from_env_vars(env).otlp_signal_config(signal)
    }

    const SIGNALS: [(Signal, &str, &str); 3] = [
        (Signal::Traces, "TRACES", "traces"),
        (Signal::Metrics, "METRICS", "metrics"),
        (Signal::Logs, "LOGS", "logs"),
    ];

    #[test]
    fn default_protocol_and_endpoint() {
        let traces = resolve(Signal::Traces, &[]);
        assert_eq!(traces.protocol, OtlpProtocol::HttpProtobuf);
        assert_eq!(traces.endpoint, "http://localhost:4318/v1/traces");
        assert_eq!(traces.timeout, Duration::from_secs(10));
        assert!(!traces.enabled);

        // Metrics and logs keep their historical gRPC default.
        for (signal, endpoint) in [(Signal::Metrics, "metrics"), (Signal::Logs, "logs")] {
            let cfg = resolve(signal, &[]);
            assert_eq!(cfg.protocol, OtlpProtocol::Grpc, "{endpoint}");
            assert_eq!(cfg.endpoint, "http://localhost:4317", "{endpoint}");
            assert!(cfg.enabled, "{endpoint}");
        }
    }

    #[test]
    fn default_endpoint_uses_agent_host() {
        let cfg = resolve(
            Signal::Logs,
            &[
                ("DD_TRACE_AGENT_URL", "http://agent.local:8126"),
                ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
            ],
        );
        assert_eq!(cfg.endpoint, "http://agent.local:4318/v1/logs");
    }

    #[test]
    fn signal_endpoint_is_used_as_is_and_wins_over_generic() {
        for (signal, upper, _) in SIGNALS {
            let var = format!("OTEL_EXPORTER_OTLP_{upper}_ENDPOINT");
            let cfg = resolve(
                signal,
                &[
                    (&var, "http://sig:4318/custom"),
                    ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://generic:4318"),
                    ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
                ],
            );
            assert_eq!(cfg.endpoint, "http://sig:4318/custom", "{upper}");
        }
    }

    #[test]
    fn generic_endpoint_gets_signal_suffix_and_keeps_base_path() {
        for (signal, _, lower) in SIGNALS {
            for base in ["http://col:4318/otel", "http://col:4318/otel/"] {
                let cfg = resolve(
                    signal,
                    &[
                        ("OTEL_EXPORTER_OTLP_ENDPOINT", base),
                        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
                    ],
                );
                assert_eq!(cfg.endpoint, format!("http://col:4318/otel/v1/{lower}"));
            }
        }
    }

    #[test]
    fn grpc_endpoint_has_no_suffix() {
        let cfg = resolve(
            Signal::Traces,
            &[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://col:4317"),
                ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "grpc"),
            ],
        );
        assert_eq!(cfg.endpoint, "http://col:4317");
    }

    #[test]
    fn empty_values_are_unset() {
        for (signal, upper, _) in SIGNALS {
            let cfg = resolve(
                signal,
                &[
                    (&format!("OTEL_EXPORTER_OTLP_{upper}_ENDPOINT"), ""),
                    (&format!("OTEL_EXPORTER_OTLP_{upper}_PROTOCOL"), ""),
                    (&format!("OTEL_EXPORTER_OTLP_{upper}_HEADERS"), ""),
                    ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://generic:4317"),
                    ("OTEL_EXPORTER_OTLP_HEADERS", "k=v"),
                ],
            );
            assert!(cfg.endpoint.contains("generic:4317"), "{upper}");
            assert_eq!(cfg.headers, [("k".to_string(), "v".to_string())]);
        }
    }

    #[test]
    fn protocol_precedence() {
        for (signal, upper, _) in SIGNALS {
            let cfg = resolve(
                signal,
                &[
                    (&format!("OTEL_EXPORTER_OTLP_{upper}_PROTOCOL"), "grpc"),
                    ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
                ],
            );
            assert_eq!(cfg.protocol, OtlpProtocol::Grpc, "{upper}");
            let cfg = resolve(signal, &[("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")]);
            assert_eq!(cfg.protocol, OtlpProtocol::HttpProtobuf, "{upper}");
        }
    }

    #[test]
    fn timeout_precedence() {
        for (signal, upper, _) in SIGNALS {
            let signal_var = format!("OTEL_EXPORTER_OTLP_{upper}_TIMEOUT");
            let cfg = resolve(
                signal,
                &[
                    (&signal_var, "1000"),
                    ("OTEL_EXPORTER_OTLP_TIMEOUT", "2000"),
                ],
            );
            assert_eq!(cfg.timeout, Duration::from_millis(1000), "{upper}");
            // Non-regression: the generic timeout applies when the signal one is unset.
            let cfg = resolve(signal, &[("OTEL_EXPORTER_OTLP_TIMEOUT", "2000")]);
            assert_eq!(cfg.timeout, Duration::from_millis(2000), "{upper}");
            // Even when the signal timeout equals the default.
            let cfg = resolve(
                signal,
                &[
                    (&signal_var, "10000"),
                    ("OTEL_EXPORTER_OTLP_TIMEOUT", "2000"),
                ],
            );
            assert_eq!(cfg.timeout, Duration::from_millis(10000), "{upper}");
        }
    }

    #[test]
    fn headers_are_percent_decoded_and_signal_wins() {
        let cfg = resolve(
            Signal::Metrics,
            &[
                ("OTEL_EXPORTER_OTLP_HEADERS", "generic=1"),
                (
                    "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
                    "api-key=a%2Cb%3Dc, other = x y ,bad,=nokey",
                ),
            ],
        );
        assert_eq!(
            cfg.headers,
            [
                ("api-key".to_string(), "a,b=c".to_string()),
                ("other".to_string(), "x y".to_string()),
            ]
        );
    }

    #[test]
    fn exporter_list_parsing() {
        for (value, expected) in [
            ("otlp", true),
            ("OTLP", true),
            ("console, otlp", true),
            ("none", false),
            ("console,jaeger", false),
            ("", false),
        ] {
            let cfg = resolve(Signal::Traces, &[("OTEL_TRACES_EXPORTER", value)]);
            assert_eq!(cfg.enabled, expected, "{value:?}");
        }
        // Non-regression: empty and invalid lists are treated as unset (default on for metrics and
        // logs, off for traces).
        for value in ["", "invalid", "console,jaeger"] {
            assert!(resolve(Signal::Metrics, &[("OTEL_METRICS_EXPORTER", value)]).enabled);
            assert!(resolve(Signal::Logs, &[("OTEL_LOGS_EXPORTER", value)]).enabled);
        }
        assert!(!resolve(Signal::Metrics, &[("OTEL_METRICS_EXPORTER", "none")]).enabled);
        assert!(!resolve(Signal::Logs, &[("DD_LOGS_OTEL_ENABLED", "false")]).enabled);
    }
}
