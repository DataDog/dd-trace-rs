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
use opentelemetry::propagation::TextMapPropagator;
use opentelemetry::trace::{
    SpanBuilder, SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState, Tracer,
    TracerProvider,
};
use opentelemetry::Context;
use std::collections::HashMap;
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
        Self::start_with_response_delay(Duration::ZERO).await
    }

    /// Like [`MockCollector::start`], but answers each request after `response_delay`.
    async fn start_with_response_delay(response_delay: Duration) -> Self {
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
                    let _ = handle_connection(stream, tx, response_delay).await;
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
    response_delay: Duration,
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
    tokio::time::sleep(response_delay).await;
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
    emit_one_sampled_span_with_parent(cfg, &Context::new());
}

/// Like [`emit_one_sampled_span`], with the span started in `parent`.
fn emit_one_sampled_span_with_parent(cfg: ConfigBuilder, parent: &Context) {
    let cfg = Arc::new(cfg.build());
    let tracer_provider = make_test_tracer(cfg).tracer_provider;
    let tracer = tracer_provider.tracer("otlp-trace-export-test");
    let span = SpanBuilder::from_name("otlp.test.span")
        .with_kind(opentelemetry::trace::SpanKind::Server)
        .start_with_context(&tracer, parent);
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

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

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

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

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

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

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

/// An OTLP timeout of 0 means no limit: a slow collector is waited for, with a single request,
/// instead of every attempt timing out at once.
#[tokio::test(flavor = "multi_thread")]
async fn test_zero_timeout_is_unlimited() {
    const RESPONSE_DELAY: Duration = Duration::from_millis(300);

    let agent = MockCollector::start().await;
    let mut slow_collector = MockCollector::start_with_response_delay(RESPONSE_DELAY).await;

    let mut cfg = Config::builder();
    cfg.set_service("otlp-zero-timeout-svc".to_string())
        .set_trace_agent_url(agent.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", slow_collector.base_url))
        .set_otlp_traces_protocol("http/protobuf".to_string())
        .set_otlp_traces_timeout(0);

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

    let trace_requests = slow_collector
        .drain_paths()
        .await
        .into_iter()
        .filter(|path| path.contains("/v1/traces"))
        .count();
    assert_eq!(
        trace_requests, 1,
        "the export should complete in one request against a slow collector"
    );
}

/// A server that accepts connections and never answers.
async fn start_stalled_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind stalled server");
    let addr = listener.local_addr().expect("failed to read local addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    format!("http://{addr}")
}

/// The OTLP timeout bounds the whole batch export, not each of its retry attempts.
#[tokio::test(flavor = "multi_thread")]
async fn test_otlp_timeout_bounds_the_whole_batch_export() {
    const TIMEOUT: Duration = Duration::from_millis(400);
    const MAX_ATTEMPTS: u32 = 5;

    let agent = MockCollector::start().await;
    let stalled_endpoint = start_stalled_server().await;

    let mut cfg = Config::builder();
    cfg.set_service("otlp-batch-timeout-svc".to_string())
        .set_trace_agent_url(agent.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{stalled_endpoint}/v1/traces"))
        .set_otlp_traces_protocol("http/protobuf".to_string())
        .set_otlp_traces_timeout(TIMEOUT.as_millis() as u32);

    let started = std::time::Instant::now();
    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < TIMEOUT * MAX_ATTEMPTS,
        "the export took {elapsed:?}, longer than one timeout budget per attempt would allow"
    );
}

/// The resource attributes and the global tags are exported on the OTLP `Resource`, next to the
/// service, environment and version that libdatadog sets itself.
#[tokio::test(flavor = "multi_thread")]
async fn test_resource_attributes_are_exported_on_the_otlp_resource() {
    let mut collector = MockCollector::start().await;

    let mut cfg = Config::builder();
    cfg.set_service("otlp-resource-svc".to_string())
        .set_env("test".to_string())
        .set_version("1.2.3".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/json".to_string())
        .set_otel_resource_attributes(vec![
            ("team".to_string(), "payments".to_string()),
            ("region".to_string(), "from-otel".to_string()),
        ])
        .set_global_tags(vec![("region".to_string(), "from-dd-tags".to_string())]);

    tokio::task::spawn_blocking(move || emit_one_sampled_span(cfg))
        .await
        .unwrap();

    let request = collector
        .next_request_with_path("/v1/traces")
        .await
        .expect("did not receive an OTLP /v1/traces request");
    let json: serde_json::Value =
        serde_json::from_str(&request.body).expect("OTLP body was not valid JSON");
    let attributes = json["resourceSpans"][0]["resource"]["attributes"]
        .as_array()
        .expect("missing resource attributes");
    let values = |key: &str| -> Vec<&str> {
        attributes
            .iter()
            .filter(|attribute| attribute["key"] == key)
            .filter_map(|attribute| attribute["value"]["stringValue"].as_str())
            .collect()
    };

    assert_eq!(values("team"), ["payments"]);
    assert_eq!(values("region"), ["from-dd-tags"]);
    assert_eq!(values("service.name"), ["otlp-resource-svc"]);
    assert_eq!(values("deployment.environment.name"), ["test"]);
    assert_eq!(values("service.version"), ["1.2.3"]);
    assert_eq!(values("telemetry.sdk.name"), ["datadog"]);
    assert_eq!(values("_dd.sdk.otlp_export"), ["true"]);
}

/// The W3C `tracestate` of a span is exported in the OTLP `Span.trace_state`, not as the
/// `w3c.tracestate` attribute of the native payload.
#[tokio::test(flavor = "multi_thread")]
async fn test_tracestate_is_exported_in_the_otlp_trace_state() {
    let mut collector = MockCollector::start().await;

    let mut cfg = Config::builder();
    cfg.set_service("otlp-tracestate-svc".to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/json".to_string());

    let remote_parent = SpanContext::new(
        TraceId::from(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210),
        SpanId::from(0x1122_3344_5566_7788),
        TraceFlags::SAMPLED,
        true,
        TraceState::from_key_value([("vendor", "value"), ("other", "state")]).unwrap(),
    );
    let parent = Context::new().with_remote_span_context(remote_parent);
    tokio::task::spawn_blocking(move || emit_one_sampled_span_with_parent(cfg, &parent))
        .await
        .unwrap();

    let request = collector
        .next_request_with_path("/v1/traces")
        .await
        .expect("did not receive an OTLP /v1/traces request");
    let json: serde_json::Value =
        serde_json::from_str(&request.body).expect("OTLP body was not valid JSON");
    let span = &json["resourceSpans"][0]["scopeSpans"][0]["spans"][0];

    assert_eq!(span["traceId"], "0123456789abcdeffedcba9876543210");
    assert_eq!(span["parentSpanId"], "1122334455667788");
    let span_id = span["spanId"].as_str().expect("missing spanId");
    assert!(!span_id.is_empty());
    assert_ne!(span_id, "1122334455667788");
    assert_eq!(
        span["traceState"],
        format!("dd=s:1;p:{span_id};t.tid:0123456789abcdef,vendor=value,other=state")
    );
    let attribute_keys: Vec<&str> = span["attributes"]
        .as_array()
        .expect("missing span attributes")
        .iter()
        .filter_map(|attribute| attribute["key"].as_str())
        .collect();
    assert!(
        !attribute_keys.contains(&"w3c.tracestate"),
        "w3c.tracestate should not be an OTLP attribute: {attribute_keys:?}"
    );
}

const TRACE_FLAG_SAMPLED: u64 = 0x1;
const TRACE_FLAGS_REMOTE_BITS: u64 = 0x300;
const TRACE_FLAG_RANDOM_TRACE_ID: u64 = 0x2;

fn otlp_config(collector: &MockCollector, service: &str) -> ConfigBuilder {
    let mut cfg = Config::builder();
    cfg.set_service(service.to_string())
        .set_trace_agent_url(collector.base_url.clone())
        .set_otel_traces_exporter("otlp".to_string())
        .set_otlp_traces_endpoint(format!("{}/v1/traces", collector.base_url))
        .set_otlp_traces_protocol("http/json".to_string());
    cfg
}

/// Returns the exported spans of the OTLP requests the collector receives until `expected` spans
/// have arrived.
async fn exported_spans(collector: &mut MockCollector, expected: usize) -> Vec<serde_json::Value> {
    let mut spans = Vec::new();
    while spans.len() < expected {
        let request = collector
            .next_trace_request()
            .await
            .unwrap_or_else(|| panic!("expected {expected} spans, received {}", spans.len()));
        let json: serde_json::Value =
            serde_json::from_str(&request.body).expect("OTLP body was not valid JSON");
        spans.extend(
            json["resourceSpans"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|resource| resource["scopeSpans"].as_array().into_iter().flatten())
                .flat_map(|scope| scope["spans"].as_array().into_iter().flatten().cloned()),
        );
    }
    spans
}

/// Starts a span in `parent`, then `children` nested spans, and ends them children first.
fn emit_span_tree(cfg: ConfigBuilder, parent: &Context, children: usize) {
    let tracer_provider = make_test_tracer(Arc::new(cfg.build())).tracer_provider;
    let tracer = tracer_provider.tracer("otlp-trace-export-test");
    let root = tracer.start_with_context("otlp.test.root", parent);
    let root_cx = Context::new().with_span(root);
    let child_spans: Vec<_> = (0..children)
        .map(|_| tracer.start_with_context("otlp.test.child", &root_cx))
        .collect();
    drop(child_spans);
    drop(root_cx);
    tracer_provider.force_flush().expect("force_flush failed");
    tracer_provider.shutdown().expect("shutdown failed");
}

fn trace_state_members(span: &serde_json::Value) -> Vec<String> {
    span["traceState"]
        .as_str()
        .expect("missing traceState")
        .split(',')
        .map(str::to_string)
        .collect()
}

fn ot_member(span: &serde_json::Value) -> Option<String> {
    trace_state_members(span)
        .into_iter()
        .find_map(|member| member.strip_prefix("ot=").map(str::to_string))
}

/// A sampled local root exports `ot` with `rv` and `th` on every span, with the sampled flag.
#[tokio::test(flavor = "multi_thread")]
async fn test_local_root_exports_ot_and_sampled_flag() {
    let mut collector = MockCollector::start().await;
    let cfg = otlp_config(&collector, "otlp-ot-svc");

    tokio::task::spawn_blocking(move || emit_span_tree(cfg, &Context::new(), 1))
        .await
        .unwrap();

    let spans = exported_spans(&mut collector, 2).await;
    assert_eq!(spans.len(), 2);
    for span in &spans {
        let ot = ot_member(span).unwrap_or_else(|| panic!("no ot member: {span}"));
        assert!(ot.contains("rv:") && ot.contains("th:"), "{ot}");
        let flags = span["flags"].as_u64().expect("missing flags");
        assert_eq!(flags & TRACE_FLAG_SAMPLED, TRACE_FLAG_SAMPLED, "{span}");
        assert_eq!(flags & TRACE_FLAGS_REMOTE_BITS, 0, "{span}");
        assert!(span["traceState"].as_str().unwrap().starts_with("dd="));
    }
}

/// A context extracted from W3C headers keeps its `ot` member and its other vendors on export,
/// and `dd=` carries the span's own ID as last parent.
#[tokio::test(flavor = "multi_thread")]
async fn test_extracted_ot_and_vendors_are_forwarded() {
    const INHERITED_OT: &str = "rv:65cd67504a538e;th:e6666666666666";
    let mut collector = MockCollector::start().await;
    let cfg = otlp_config(&collector, "otlp-forward-svc");
    let carrier = HashMap::from([
        (
            "traceparent".to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        ),
        (
            "tracestate".to_string(),
            format!("dd=s:2;t.dm:-3,ot={INHERITED_OT},vendor=x"),
        ),
    ]);

    tokio::task::spawn_blocking(move || {
        let components = make_test_tracer(Arc::new(cfg.build()));
        let parent = components.propagator.extract(&carrier);
        let tracer = components.tracer_provider.tracer("otlp-trace-export-test");
        drop(tracer.start_with_context("otlp.test.span", &parent));
        components
            .tracer_provider
            .force_flush()
            .expect("force_flush failed");
        components
            .tracer_provider
            .shutdown()
            .expect("shutdown failed");
    })
    .await
    .unwrap();

    let spans = exported_spans(&mut collector, 1).await;
    assert_eq!(spans.len(), 1);
    let span_id = spans[0]["spanId"].as_str().unwrap();
    let members = trace_state_members(&spans[0]);
    assert!(
        members[0].starts_with(&format!("dd=s:2;p:{span_id}")),
        "{members:?}"
    );
    assert_eq!(members[1], format!("ot={INHERITED_OT}"));
    assert_eq!(members[2], "vendor=x");
}

/// Every span of a trace carries the tracestate, including the root, and a user `tracestate`
/// attribute does not win over it.
#[tokio::test(flavor = "multi_thread")]
async fn test_every_span_exports_the_tracestate_over_a_user_attribute() {
    let mut collector = MockCollector::start().await;
    let cfg = otlp_config(&collector, "otlp-every-span-svc");

    tokio::task::spawn_blocking(move || {
        let tracer_provider = make_test_tracer(Arc::new(cfg.build())).tracer_provider;
        let tracer = tracer_provider.tracer("otlp-trace-export-test");
        let root = tracer.start("otlp.test.root");
        let root_cx = Context::new().with_span(root);
        let mut child = tracer.start_with_context("otlp.test.child", &root_cx);
        opentelemetry::trace::Span::set_attribute(
            &mut child,
            opentelemetry::KeyValue::new("tracestate", "user"),
        );
        drop(child);
        drop(root_cx);
        tracer_provider.force_flush().expect("force_flush failed");
        tracer_provider.shutdown().expect("shutdown failed");
    })
    .await
    .unwrap();

    let spans = exported_spans(&mut collector, 2).await;
    assert_eq!(spans.len(), 2);
    for span in &spans {
        let state = span["traceState"].as_str().expect("missing traceState");
        assert!(state.starts_with("dd=s:1;p:"), "{state}");
        let flags = span["flags"].as_u64().expect("missing flags");
        assert_eq!(flags & TRACE_FLAG_SAMPLED, TRACE_FLAG_SAMPLED, "{span}");
        assert_eq!(flags & TRACE_FLAGS_REMOTE_BITS, 0, "{span}");
        assert_eq!(flags & TRACE_FLAG_RANDOM_TRACE_ID, 0, "{span}");
    }
}

/// A partial flush exports the finished children, while the root is still open, with the
/// tracestate, and the root span follows with it.
#[tokio::test(flavor = "multi_thread")]
async fn test_partial_flush_chunks_export_the_tracestate() {
    let mut collector = MockCollector::start().await;
    let mut cfg = otlp_config(&collector, "otlp-partial-flush-svc");
    cfg.set_trace_partial_flush_enabled(true)
        .set_trace_partial_flush_min_spans(2);
    let (root_ended_tx, root_ended_rx) = std::sync::mpsc::channel::<()>();

    let exporter = tokio::task::spawn_blocking(move || {
        let tracer_provider = make_test_tracer(Arc::new(cfg.build())).tracer_provider;
        let tracer = tracer_provider.tracer("otlp-trace-export-test");
        let root = tracer.start("otlp.test.root");
        let root_cx = Context::new().with_span(root);
        let children: Vec<_> = (0..4)
            .map(|_| tracer.start_with_context("otlp.test.child", &root_cx))
            .collect();
        drop(children);
        tracer_provider.force_flush().expect("force_flush failed");
        root_ended_rx.recv().expect("test did not signal the root");
        drop(root_cx);
        tracer_provider.force_flush().expect("force_flush failed");
        tracer_provider.shutdown().expect("shutdown failed");
    });

    let children = exported_spans(&mut collector, 4).await;
    let root_span_id = children[0]["parentSpanId"].as_str().unwrap().to_string();
    for span in &children {
        assert_eq!(span["parentSpanId"], root_span_id.as_str(), "{span}");
        assert_ne!(span["spanId"], root_span_id.as_str(), "{span}");
    }
    root_ended_tx.send(()).unwrap();
    let root = exported_spans(&mut collector, 1).await;
    exporter.await.unwrap();

    assert_eq!(root[0]["spanId"], root_span_id.as_str());
    for span in children.iter().chain(&root) {
        let flags = span["flags"].as_u64().expect("missing flags");
        assert_eq!(flags & TRACE_FLAG_SAMPLED, TRACE_FLAG_SAMPLED, "{span}");
        assert!(ot_member(span).is_some(), "{span}");
        assert!(span["traceState"].as_str().unwrap().starts_with("dd="));
    }
}
