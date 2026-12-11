// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Exposure writer: sends recorded exposures through the Agent EVP proxy.
//!
//! The provider pushes exposures to the [`FlagsState`] queue. This worker
//! drains it every [`FLUSH_INTERVAL`], deduplicates, and POSTs the batches to
//! `{agent}/evp_proxy/v2/api/v2/exposures`. Delivery is fire-and-forget: a
//! failed request is logged and the batch is dropped.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hyper::body::Bytes;
use hyper::http::uri::PathAndQuery;
use hyper::{Method, Request, Uri};
use libdd_capabilities_impl::{HttpClientCapability, NativeCapabilities};
use libdd_ffe::telemetry::exposures::{
    encode_exposure_batch, ExposureDeduplicator, FfeExposure, FfeExposureBatch,
};
use libdd_ffe::telemetry::FfeTelemetryContext;
use libdd_shared_runtime::{BasicRuntime, SharedRuntime, Worker};

use crate::core::configuration::Config;
use crate::feature_flags::state::FlagsState;

/// How often buffered exposures are flushed (same as the other tracers).
pub(crate) const FLUSH_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum size of one request body (same as `DEFAULT_EVP_PAYLOAD_SIZE_LIMIT`
/// in dd-trace-py: the intake limit is about 5.1 MB).
pub(crate) const EVP_PAYLOAD_SIZE_LIMIT: usize = 5 << 20;

/// Timeout for a single request to the Agent.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const EXPOSURES_PATH: &str = "/evp_proxy/v2/api/v2/exposures";
const SUBDOMAIN_HEADER: &str = "X-Datadog-EVP-Subdomain";
const SUBDOMAIN_VALUE: &str = "event-platform-intake";
const USER_AGENT: &str = "dd-trace-rs";

/// Fixed JSON overhead assumed per exposure when estimating payload size.
const EXPOSURE_OVERHEAD_BYTES: usize = 256;

/// Error starting the exposure writer.
#[derive(Debug)]
pub(crate) enum ExposureWriterError {
    InvalidAgentUri,
    SpawnFailed(String),
}

impl fmt::Display for ExposureWriterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAgentUri => write!(f, "invalid agent URI"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn exposure writer: {msg}"),
        }
    }
}

/// Periodically flushes feature flag exposures to the Agent.
///
/// Runs as a [`Worker`] on the tracer's shared runtime. [`Worker::shutdown`]
/// flushes whatever is still buffered.
pub(crate) struct ExposureWriterWorker {
    state: Arc<FlagsState>,
    context: FfeTelemetryContext,
    endpoint: Uri,
    client: NativeCapabilities,
    deduplicator: ExposureDeduplicator,
    interval_period: Duration,
    /// Built lazily: `tokio::time::interval` needs a runtime context, and
    /// `start` runs on the caller's thread.
    interval: Option<tokio::time::Interval>,
}

impl fmt::Debug for ExposureWriterWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExposureWriterWorker")
            .finish_non_exhaustive()
    }
}

impl ExposureWriterWorker {
    /// Spawns the writer on `shared_runtime` and tells the queue a consumer exists.
    pub(crate) fn start(
        config: &Config,
        state: Arc<FlagsState>,
        shared_runtime: &Arc<BasicRuntime>,
    ) -> Result<(), ExposureWriterError> {
        let context = FfeTelemetryContext {
            service: config.service().to_string(),
            env: config.env().unwrap_or_default().to_string(),
            version: config.version().unwrap_or_default().to_string(),
        };
        let worker = Self::new(state, context, &config.trace_agent_url(), FLUSH_INTERVAL)?;
        worker.state.exposures().set_consumer_active(true);
        shared_runtime
            .spawn_worker(worker, false)
            .map(|_handle| ())
            .map_err(|e| ExposureWriterError::SpawnFailed(e.to_string()))
    }

    pub(crate) fn new(
        state: Arc<FlagsState>,
        context: FfeTelemetryContext,
        agent_url: &str,
        interval_period: Duration,
    ) -> Result<Self, ExposureWriterError> {
        let endpoint = exposures_uri(agent_url).ok_or(ExposureWriterError::InvalidAgentUri)?;
        Ok(Self {
            state,
            context,
            endpoint,
            client: NativeCapabilities::new_periodic(),
            deduplicator: ExposureDeduplicator::default(),
            interval_period,
            interval: None,
        })
    }

    async fn flush(&mut self) {
        let dropped = self.state.exposures().take_dropped();
        if dropped > 0 {
            crate::dd_debug!("ExposureWriter: dropped {dropped} exposures (queue full)");
        }
        let exposures = self.state.exposures().drain();
        for chunk in chunk_exposures(exposures, EVP_PAYLOAD_SIZE_LIMIT) {
            if let Some(payload) = self.encode(chunk) {
                self.send(payload).await;
            }
        }
    }

    fn encode(&self, exposures: Vec<FfeExposure>) -> Option<String> {
        let batch = FfeExposureBatch {
            context: self.context.clone(),
            exposures,
        };
        match encode_exposure_batch(&self.deduplicator, batch) {
            Ok(payload) => payload,
            Err(e) => {
                crate::dd_debug!("ExposureWriter: failed to encode exposures: {e}");
                None
            }
        }
    }

    async fn send(&self, payload: String) {
        let request = match build_request(&self.endpoint, payload) {
            Ok(request) => request,
            Err(e) => {
                crate::dd_debug!("ExposureWriter: failed to build request: {e}");
                return;
            }
        };
        match tokio::time::timeout(REQUEST_TIMEOUT, self.client.request(request)).await {
            Ok(Ok(response)) if response.status().is_success() => {}
            Ok(Ok(response)) => {
                crate::dd_warn!(
                    "ExposureWriter: agent rejected exposures with status {}",
                    response.status()
                );
            }
            Ok(Err(e)) => crate::dd_debug!("ExposureWriter: sending exposures failed: {e}"),
            Err(_) => crate::dd_debug!("ExposureWriter: sending exposures timed out"),
        }
    }
}

#[async_trait]
impl Worker for ExposureWriterWorker {
    async fn run(&mut self) {
        self.flush().await;
    }

    async fn trigger(&mut self) {
        let period = self.interval_period;
        let interval = self.interval.get_or_insert_with(|| {
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval
        });
        interval.tick().await;
    }

    async fn shutdown(&mut self) {
        self.flush().await;
    }
}

/// Builds `{agent_url}/evp_proxy/v2/api/v2/exposures`, keeping the scheme and
/// authority (which also carries the socket path for `unix://` agent URLs).
fn exposures_uri(agent_url: &str) -> Option<Uri> {
    let base = libdd_common::parse_uri(agent_url).ok()?;
    let mut parts = base.into_parts();
    parts.path_and_query = Some(PathAndQuery::from_static(EXPOSURES_PATH));
    Uri::from_parts(parts).ok()
}

fn build_request(endpoint: &Uri, payload: String) -> Result<Request<Bytes>, hyper::http::Error> {
    Request::builder()
        .method(Method::POST)
        .uri(endpoint.clone())
        .header("Content-Type", "application/json")
        .header(SUBDOMAIN_HEADER, SUBDOMAIN_VALUE)
        .header("User-Agent", USER_AGENT)
        .body(Bytes::from(payload))
}

fn estimated_size(exposure: &FfeExposure) -> usize {
    EXPOSURE_OVERHEAD_BYTES
        + exposure.flag_key.len()
        + exposure.subject_id.len()
        + exposure.subject_attributes_json.len()
        + exposure.allocation_key.len()
        + exposure.variant.len()
        + exposure.features_json.len()
}

/// Splits `exposures` into groups whose estimated payload stays under `limit`.
/// An exposure larger than `limit` is sent alone.
pub(crate) fn chunk_exposures(exposures: Vec<FfeExposure>, limit: usize) -> Vec<Vec<FfeExposure>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut size = 0;
    for exposure in exposures {
        let exposure_size = estimated_size(&exposure);
        if !current.is_empty() && size + exposure_size > limit {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += exposure_size;
        current.push(exposure);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn exposure(flag: &str, subject: &str) -> FfeExposure {
        FfeExposure {
            timestamp_ms: 42,
            flag_key: flag.to_string(),
            subject_id: subject.to_string(),
            subject_attributes_json: r#"{"tier":"gold"}"#.to_string(),
            allocation_key: "alloc".to_string(),
            variant: "on".to_string(),
            serial_id: Some(0),
            features_json: String::new(),
        }
    }

    fn context() -> FfeTelemetryContext {
        FfeTelemetryContext {
            service: "svc".to_string(),
            env: "prod".to_string(),
            version: "1.2".to_string(),
        }
    }

    struct Captured {
        head: String,
        body: String,
    }

    /// Serves `count` requests with 202 and reports each one on the channel.
    fn mock_agent(count: usize) -> (String, mpsc::Receiver<Captured>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..count {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let captured = read_request(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = tx.send(captured);
            }
        });
        (url, rx)
    }

    fn read_request(stream: &mut std::net::TcpStream) -> Captured {
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            data.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&data).to_string();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::to_string)
                    })
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= length || n == 0 {
                    return Captured {
                        head: head.to_string(),
                        body: body.to_string(),
                    };
                }
            } else if n == 0 {
                return Captured {
                    head: text,
                    body: String::new(),
                };
            }
        }
    }

    #[test]
    fn chunking_respects_limit() {
        let size = estimated_size(&exposure("f", "u"));
        let chunks = chunk_exposures((0..5).map(|_| exposure("f", "u")).collect(), size * 2);
        assert_eq!(
            chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![2, 2, 1]
        );
        assert!(chunk_exposures(vec![], size).is_empty());
        let oversized = chunk_exposures(vec![exposure("f", "u")], 1);
        assert_eq!(oversized.len(), 1);
    }

    #[test]
    fn uri_building() {
        let uri = exposures_uri("http://localhost:8126").expect("uri");
        assert_eq!(
            uri.to_string(),
            "http://localhost:8126/evp_proxy/v2/api/v2/exposures"
        );
        assert!(exposures_uri("unix:///var/run/datadog/apm.socket").is_some());
    }

    #[tokio::test]
    async fn flushes_and_deduplicates_across_flushes() {
        let (url, rx) = mock_agent(2);
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker =
            ExposureWriterWorker::new(Arc::clone(&state), context(), &url, FLUSH_INTERVAL)
                .expect("worker");

        state.exposures().push(exposure("flag", "user"));
        worker.run().await;
        let first = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first request");
        assert!(first
            .head
            .starts_with("POST /evp_proxy/v2/api/v2/exposures "));
        let head = first.head.to_ascii_lowercase();
        assert!(head.contains("content-type: application/json"));
        assert!(head.contains("x-datadog-evp-subdomain: event-platform-intake"));
        let body: serde_json::Value = serde_json::from_str(&first.body).expect("json");
        assert_eq!(body["context"]["service"], "svc");
        assert_eq!(body["context"]["env"], "prod");
        assert_eq!(body["context"]["version"], "1.2");
        assert_eq!(body["exposures"][0]["flag"]["key"], "flag");
        assert_eq!(body["exposures"][0]["subject"]["id"], "user");
        assert_eq!(
            body["exposures"][0]["subject"]["attributes"]["tier"],
            "gold"
        );

        // Identical exposure is deduplicated; a different subject is sent.
        state.exposures().push(exposure("flag", "user"));
        worker.run().await;
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        state.exposures().push(exposure("flag", "other"));
        worker.shutdown().await;
        let second = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second request");
        let body: serde_json::Value = serde_json::from_str(&second.body).expect("json");
        assert_eq!(body["exposures"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["exposures"][0]["subject"]["id"], "other");
    }

    #[tokio::test]
    async fn network_errors_do_not_panic() {
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker = ExposureWriterWorker::new(
            Arc::clone(&state),
            context(),
            "http://127.0.0.1:1",
            FLUSH_INTERVAL,
        )
        .expect("worker");
        state.exposures().push(exposure("flag", "user"));
        worker.run().await;
        assert!(state.exposures().drain().is_empty());
    }
}
