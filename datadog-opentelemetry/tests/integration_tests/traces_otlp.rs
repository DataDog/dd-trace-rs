// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! In-repo integration test for OTLP trace export.
//!
//! These tests start an application that uses only the Datadog tracer's own OpenTelemetry-shim API
//! (no external OpenTelemetry SDK setup) and verify that, when `OTEL_TRACES_EXPORTER=otlp` is set,
//! sampled spans are emitted as OTLP HTTP (JSON or protobuf, per
//! `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL`) to a local HTTP endpoint instead of to the Datadog agent
//! in MessagePack.
//!
//! Adapted from the draft PR #251 by Brian Marks.
//!
//! A minimal local HTTP server doubles as both the Datadog agent (`/info`, so the trace exporter
//! worker can start) and the OTLP collector (`/v1/traces`, which captures the exported payload).

use std::sync::Arc;
use std::time::Duration;

use datadog_opentelemetry::configuration::{Config, ConfigBuilder};
use datadog_opentelemetry::make_test_tracer;
use opentelemetry::trace::{SpanBuilder, TracerProvider};
use opentelemetry::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// A captured HTTP request received by the mock collector.
#[derive(Debug, Clone)]
struct CapturedRequest {
    path: String,
    content_type: Option<String>,
    headers: Vec<(String, String)>,
    body: String,
}

/// A mock server that serves the agent `/info` endpoint and captures every request it receives
/// (OTLP `/v1/traces` and native `/v0.4/traces` alike).
struct MockCollector {
    base_url: String,
    rx: mpsc::UnboundedReceiver<CapturedRequest>,
}

impl MockCollector {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind mock collector");
        let addr = listener.local_addr().expect("failed to read local addr");
        let base_url = format!("http://{addr}");
        let (tx, rx) = mpsc::unbounded_channel();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, tx).await;
                });
            }
        });

        MockCollector { base_url, rx }
    }

    /// Waits for the next OTLP `/v1/traces` request, ignoring `/info` polls, with a timeout.
    async fn next_trace_request(&mut self) -> Option<CapturedRequest> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Some(req)) if req.path.contains("/v1/traces") => return Some(req),
                Ok(Some(_)) => continue, // ignore /info and other polls
                Ok(None) => return None,
                Err(_) => return None,
            }
        }
    }

    /// Waits for the next request whose path contains `needle`, with a timeout.
    async fn next_request_with_path(&mut self, needle: &str) -> Option<CapturedRequest> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Some(req)) if req.path.contains(needle) => return Some(req),
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => return None,
            }
        }
    }

    /// Returns the paths of all requests received, stopping once the collector has been idle for a
    /// short grace period (the server records a request just after answering it).
    async fn drain_paths(&mut self) -> Vec<String> {
        let mut paths = Vec::new();
        while let Ok(Some(req)) =
            tokio::time::timeout(Duration::from_millis(500), self.rx.recv()).await
        {
            paths.push(req.path);
        }
        paths
    }
}

/// Reads a single HTTP/1.1 request from the stream, records it, and responds with a minimal 200.
async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    tx: mpsc::UnboundedSender<CapturedRequest>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    // Read until we have the full headers section.
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();

    let mut content_length = 0usize;
    let mut content_type = None;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_string();
            let value = value.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(value.clone());
            }
            headers.push((name.to_lowercase(), value));
        }
    }

    // Read the remaining body bytes.
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }

    // Respond to `/info` with a minimal agent info payload; everything else gets an empty 200.
    let response_body = if path.contains("/info") {
        br#"{"endpoints":["/v0.4/traces"],"client_drop_p0s":true}"#.to_vec()
    } else {
        b"{}".to_vec()
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response_body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(&response_body).await?;
    stream.flush().await?;

    let _ = tx.send(CapturedRequest {
        path,
        content_type,
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    });
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Builds a tracer wired for OTLP export against the mock collector and emits one sampled span.
///
/// The default Datadog sampler keeps all root spans (rate 1.0), so a normally-started span is
/// sampled — and therefore exported — without forcing a sampling decision on the span builder.
fn emit_one_sampled_span(cfg: ConfigBuilder) {
    emit_one_sampled_span_with_attributes(cfg, vec![]);
}

fn emit_one_sampled_span_with_attributes(
    cfg: ConfigBuilder,
    attributes: Vec<opentelemetry::KeyValue>,
) {
    let cfg = Arc::new(cfg.build());
    let tracer_provider = make_test_tracer(cfg).tracer_provider;
    let tracer = tracer_provider.tracer("otlp-trace-export-test");
    let span = SpanBuilder::from_name("otlp.test.span")
        .with_kind(opentelemetry::trace::SpanKind::Server)
        .with_attributes(attributes)
        .start_with_context(&tracer, &Context::new());
    drop(span);
    tracer_provider.force_flush().expect("force_flush failed");
    tracer_provider.shutdown().expect("shutdown failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_otlp_traces_exported_to_local_endpoint() {
    let mut collector = MockCollector::start().await;

    // No OpenTelemetry SDK is configured by the app — only the Datadog tracer config selects OTLP.
    let mut cfg = Config::builder();
    cfg.set_service("otlp-export-svc".to_string())
        .set_env("test".to_string())
        .set_version("9.9.9".to_string())
        // Agent URL serves `/info` so the exporter worker can start; OTLP endpoint is separate.
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/json".to_string())
        .set_otlp_traces_headers("dd-protocol=otlp,team=intake".to_string());

    std::thread::spawn(move || emit_one_sampled_span(cfg));

    let request = collector
        .next_trace_request()
        .await
        .expect("did not receive an OTLP /v1/traces request");

    // OTLP HTTP/JSON: posted to /v1/traces with JSON content type.
    assert!(
        request.path.ends_with("/v1/traces"),
        "path was {}",
        request.path
    );
    assert_eq!(request.content_type.as_deref(), Some("application/json"));

    // Custom OTLP headers were forwarded.
    assert!(
        request
            .headers
            .iter()
            .any(|(k, v)| k == "dd-protocol" && v == "otlp"),
        "missing dd-protocol header, got {:?}",
        request.headers
    );

    // Canonical OTLP JSON shape produced by libdatadog's otlp_encoder.
    let json: serde_json::Value =
        serde_json::from_str(&request.body).expect("OTLP body was not valid JSON");
    let resource_spans = json
        .get("resourceSpans")
        .and_then(|v| v.as_array())
        .expect("missing resourceSpans");
    assert!(!resource_spans.is_empty(), "resourceSpans was empty");

    // The exported payload contains our span name and lowerCamelCase OTLP keys, confirming the
    // OTLP encoding path (rather than Datadog MessagePack).
    let body_str = request.body;
    assert!(
        body_str.contains("otlp.test.span"),
        "exported payload did not contain the span name: {body_str}"
    );
    assert!(
        body_str.contains("traceId") && body_str.contains("spanId"),
        "exported payload was not lowerCamelCase OTLP JSON: {body_str}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_otlp_traces_exported_as_protobuf() {
    let mut collector = MockCollector::start().await;

    // Same wiring as the JSON test, but selecting the OTel-standard http/protobuf encoding.
    let mut cfg = Config::builder();
    cfg.set_service("otlp-protobuf-svc".to_string())
        .set_env("test".to_string())
        .set_version("9.9.9".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/protobuf".to_string());

    std::thread::spawn(move || emit_one_sampled_span(cfg));

    let request = collector
        .next_trace_request()
        .await
        .expect("did not receive an OTLP /v1/traces request");

    // OTLP HTTP/protobuf: posted to /v1/traces with the protobuf content type.
    assert!(
        request.path.ends_with("/v1/traces"),
        "path was {}",
        request.path
    );
    assert_eq!(
        request.content_type.as_deref(),
        Some("application/x-protobuf")
    );

    // The payload is binary protobuf, not JSON. Proto string fields are UTF-8, so the span name
    // still appears verbatim in the bytes, while the lowerCamelCase JSON keys do not.
    assert!(
        request.body.contains("otlp.test.span"),
        "protobuf payload did not contain the span name"
    );
    assert!(
        !request.body.contains("resourceSpans"),
        "protobuf payload unexpectedly looked like OTLP JSON: {}",
        request.body
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_default_protocol_is_http_protobuf_and_list_is_parsed() {
    let mut collector = MockCollector::start().await;

    // `console` is ignored, `otlp` enables the export. The protocol is not set: the default is
    // http/protobuf. The generic endpoint is a base to which `/v1/traces` is appended.
    let mut cfg = Config::builder();
    cfg.set_service("otlp-default-svc".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("console, otlp".to_string())
        .set_otlp_endpoint(collector.base_url.clone());

    std::thread::spawn(move || emit_one_sampled_span(cfg));

    let request = collector
        .next_trace_request()
        .await
        .expect("did not receive an OTLP /v1/traces request");
    assert_eq!(request.path, "/v1/traces");
    assert_eq!(
        request.content_type.as_deref(),
        Some("application/x-protobuf")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_native_export_unchanged_without_otlp() {
    let mut collector = MockCollector::start().await;

    let mut cfg = Config::builder();
    cfg.set_service("native-svc".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("console".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url));

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

    // The native export goes to the agent...
    assert!(
        collector
            .next_request_with_path("/v0.4/traces")
            .await
            .is_some(),
        "expected a native /v0.4/traces request"
    );
    // ...and nothing is sent to the OTLP endpoint.
    let paths = collector.drain_paths().await;
    assert!(
        !paths.iter().any(|p| p.contains("/v1/traces")),
        "no OTLP request expected without `otlp` exporter, but received: {paths:?}"
    );
}

/// `OTEL_TRACES_EXPORTER=none` disables tracing: nothing is exported, neither over OTLP nor to the
/// Datadog agent, even though an OTLP endpoint is configured.
#[tokio::test(flavor = "multi_thread")]
async fn test_traces_exporter_none_does_not_export() {
    let mut collector = MockCollector::start().await;

    let mut cfg = Config::builder();
    cfg.set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("none".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url));

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

    let paths = collector.drain_paths().await;
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("/v1/traces") || p.contains("/v0.4/traces")),
        "no trace export expected with exporter `none`, but received: {paths:?}"
    );
}

/// Exports one span over OTLP http/json, with the OTel semantics mode on or off, and returns the
/// request body.
async fn export_json_with_semantics(otel_semantics: bool) -> String {
    let mut collector = MockCollector::start().await;
    let mut cfg = Config::builder();
    cfg.set_service("otlp-semantics-svc".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/json".to_string())
        .set_trace_otel_semantics_enabled(otel_semantics);

    std::thread::spawn(move || emit_one_sampled_span(cfg));

    collector
        .next_trace_request()
        .await
        .expect("did not receive an OTLP /v1/traces request")
        .body
}

#[tokio::test(flavor = "multi_thread")]
async fn test_otlp_default_mode_has_datadog_attributes() {
    let body = export_json_with_semantics(false).await;
    for key in ["resource.name", "span.type", "operation.name"] {
        assert!(body.contains(key), "default mode is missing {key}: {body}");
    }
    assert!(
        body.contains("datadog"),
        "no datadog semantics marker: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_otlp_otel_semantics_mode_drops_datadog_attributes() {
    let body = export_json_with_semantics(true).await;
    for key in ["resource.name", "span.type", "operation.name"] {
        assert!(!body.contains(key), "OTel mode still has {key}: {body}");
    }
    assert!(
        body.contains("datadog.sdk.semantics"),
        "missing semantics resource attribute: {body}"
    );
    assert!(body.contains("\"otel\""), "semantics is not otel: {body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_otlp_otel_semantics_mode_keeps_http_attribute_keys_and_types() {
    let mut collector = MockCollector::start().await;
    let mut cfg = Config::builder();
    cfg.set_service("otlp-http-svc".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/json".to_string())
        .set_trace_otel_semantics_enabled(true);
    let attributes = vec![
        opentelemetry::KeyValue::new("http.request.method", "GET"),
        opentelemetry::KeyValue::new("http.response.status_code", 200_i64),
        opentelemetry::KeyValue::new("server.address", "weblog"),
        opentelemetry::KeyValue::new("url.full", "http://weblog:7777/"),
        opentelemetry::KeyValue::new("user_agent.original", "curl"),
    ];

    std::thread::spawn(move || emit_one_sampled_span_with_attributes(cfg, attributes));

    let body = collector
        .next_trace_request()
        .await
        .expect("did not receive an OTLP /v1/traces request")
        .body;
    let json: serde_json::Value = serde_json::from_str(&body).expect("invalid JSON");
    let span = &json["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    let attr = |key: &str| {
        span["attributes"]
            .as_array()
            .expect("no attributes")
            .iter()
            .find(|kv| kv["key"] == key)
            .map(|kv| kv["value"].clone())
    };

    assert_eq!(attr("http.request.method").unwrap()["stringValue"], "GET");
    assert_eq!(attr("server.address").unwrap()["stringValue"], "weblog");
    assert_eq!(
        attr("url.full").unwrap()["stringValue"],
        "http://weblog:7777/"
    );
    assert_eq!(attr("user_agent.original").unwrap()["stringValue"], "curl");
    // Integers stay integers (OTLP JSON encodes int64 as a string).
    let status = attr("http.response.status_code").expect("missing status code");
    assert!(status.get("intValue").is_some(), "not an int: {status}");
    for legacy in [
        "http.method",
        "http.status_code",
        "http.server_name",
        "http.url",
        "http.useragent",
    ] {
        assert!(attr(legacy).is_none(), "unexpected {legacy}: {body}");
    }
}
